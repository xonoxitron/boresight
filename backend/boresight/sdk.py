"""Zero-server in-process Python SDK (`BoresightKB` and `AsyncBoresightKB`).

Embeds the entire Boresight SQLite + FTS5 + Int8 vector + custom-docs +
engagements + receipts KB directly from a single `.db` file without starting
an HTTP server. Strictly offline (never imports `boresight.models`).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TypedDict

from .config import BoresightSettings
from .core.custom_docs import (
    delete_custom_doc,
    get_custom_doc,
    list_custom_docs,
    normalize_slug,
    upsert_custom_doc,
)
from .core.db import Database
from .core.subdomains import SubdomainStore
from .core.taxonomy import class_of, guess_weakness
from .core.tools import ToolError, ToolRuntime
from .engine.embeddings import HybridSearchEngine

VALID_TRIAGE_TEMPLATES: Tuple[str, ...] = ("h1", "bugcrowd", "intigriti", "jira", "ghsa")
_SEV_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
    "none": 0,
}
_PRIORITY_ORDER: Dict[str, int] = {
    "P0-KEV": 0,
    "P1-HIGH": 1,
    "P2-MED": 2,
    "P3-INFO": 3,
}
_VALID_FAIL_ON: Tuple[str, ...] = ("none", "kev", "critical", "high", "medium", "low")


# ---------------------------------------------------------------------------
# TypedDict Return Schemas
# ---------------------------------------------------------------------------


class SearchResultItem(TypedDict, total=False):
    scope: str
    id: Any
    report_id: int
    slug: str
    title: str
    program: Optional[str]
    product: Optional[str]
    source: Optional[str]
    severity: Optional[str]
    vuln_class: Optional[str]
    status: Optional[str]
    bounty_usd: Optional[float]
    snippet: str
    url: Optional[str]
    rrf_score: float
    semantic_score: Optional[float]
    lexical_score: Optional[float]
    kev: bool


class HybridSearchResult(TypedDict, total=False):
    query: str
    scope: str
    source: Optional[str]
    requested_mode: str
    effective_mode: str
    degraded_to_lexical: bool
    elapsed_ms: float
    total: int
    results: List[SearchResultItem]


class HuntTargetResult(TypedDict, total=False):
    target: str
    matched_program: Optional[str]
    focus: Optional[str]
    technologies: List[str]
    summary: Dict[str, Any]
    program_history: Optional[Dict[str, Any]]
    attack_surface: Optional[Dict[str, Any]]
    bypasses: List[Dict[str, Any]]
    stack_cves: List[Dict[str, Any]]
    dossier_md: str
    receipt: Dict[str, Any]


class EnrichFindingsResult(TypedDict, total=False):
    format_detected: str
    summary: Dict[str, Any]
    findings: List[Dict[str, Any]]
    nuclei_commands: List[str]
    policy_violations: List[Dict[str, Any]]
    markdown: str
    sarif: Dict[str, Any]
    receipt: Dict[str, Any]


class DiffFindingsResult(TypedDict, total=False):
    summary: Dict[str, Any]
    new: List[Dict[str, Any]]
    fixed: List[Dict[str, Any]]
    persisting: List[Dict[str, Any]]
    escalated: List[Dict[str, Any]]
    baseline_summary: Dict[str, Any]
    current_summary: Dict[str, Any]
    policy_passed: bool
    policy_violations: List[Dict[str, Any]]
    markdown: str


class BountyRange(TypedDict, total=False):
    min: int
    p25: int
    median: int
    p75: int
    max: int


class TriageResult(TypedDict, total=False):
    mode: str
    template: str
    duplicate_risk: int
    informative_risk: int
    predicted_class: str
    predicted_class_name: str
    predicted_cwe: str
    predicted_severity: str
    estimated_bounty_usd: BountyRange
    verdict_summary: str
    impact_strengthening_steps: List[str]
    finding_draft_md: str
    nearest_neighbors: List[Dict[str, Any]]
    rejected_precedents: List[Dict[str, Any]]
    program_profile: Optional[Dict[str, Any]]
    receipt: Dict[str, Any]
    telemetry: Dict[str, Any]


class AskResult(TypedDict, total=False):
    answer: str
    citations: List[Dict[str, Any]]
    receipt_id: str
    receipt_hmac: str
    telemetry: Dict[str, Any]
    context: Dict[str, Any]


class ReceiptVerificationResult(TypedDict, total=False):
    ok: bool
    chain_valid: bool
    scope: str
    session_id: Optional[str]
    checked: int
    count: int
    broken: List[str]
    broken_ids: List[str]
    key_ids: List[str]
    error: Optional[str]


class ReceiptRotationResult(TypedDict, total=False):
    key_id: str
    previous_key_id: Optional[str]
    keyring_path: str
    key_count: int
    rotated_at: str


class EngagementArtifactRecord(TypedDict, total=False):
    id: int
    engagement_slug: str
    kind: str
    title: str
    ref_id: Optional[str]
    payload: Any
    payload_json: Optional[str]
    content_md: Optional[str]
    content_sha256: Optional[str]
    created_at: str


class EngagementRecord(TypedDict, total=False):
    id: int
    slug: str
    name: str
    title: str
    target: Optional[str]
    program: Optional[str]
    scope: Any
    scope_json: Optional[str]
    status: str
    notes: Optional[str]
    artifact_count: int
    artifacts: List[EngagementArtifactRecord]
    created_at: str
    updated_at: str


class CustomDocRecord(TypedDict, total=False):
    id: int
    slug: str
    title: str
    program: Optional[str]
    vuln_class: Optional[str]
    severity: Optional[str]
    tags: List[str]
    source_path: Optional[str]
    content: str
    content_sha256: str
    created_at: str
    updated_at: str
    embedded: bool


__all__ = [
    "BoresightKB",
    "AsyncBoresightKB",
    "VALID_TRIAGE_TEMPLATES",
    "SearchResultItem",
    "HybridSearchResult",
    "HuntTargetResult",
    "EnrichFindingsResult",
    "DiffFindingsResult",
    "BountyRange",
    "TriageResult",
    "AskResult",
    "ReceiptVerificationResult",
    "ReceiptRotationResult",
    "EngagementArtifactRecord",
    "EngagementRecord",
    "CustomDocRecord",
]


# ---------------------------------------------------------------------------
# Defensive Cross-Module Integration Helpers
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _call_supported(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Invoke `fn` passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw:
        return fn(*args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in params}
    return fn(*args, **filtered)


def _run_coro_sync(coro: Any) -> Any:
    """Run an async coroutine synchronously, even if called while an event loop is active."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    result_box: Dict[str, Any] = {}
    err_box: List[BaseException] = []

    def _runner() -> None:
        try:
            result_box["value"] = asyncio.run(coro)
        except BaseException as exc:  # pragma: no cover
            err_box.append(exc)

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if err_box:
        raise err_box[0]
    return result_box.get("value")


# ---------------------------------------------------------------------------
# Engagement Storage Helpers (Schema-Aligned Fallback + DB Delegation)
# ---------------------------------------------------------------------------

_ENGAGEMENTS_DDL = """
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


def _state_write_ctx(db: Database) -> Any:
    if hasattr(db, "state_write_tx") and callable(getattr(db, "state_write_tx")):
        return db.state_write_tx()
    return db.write_tx()


def _state_fetchone(db: Database, sql: str, params: Sequence[Any] = ()) -> Any:
    if hasattr(db, "state_fetchone") and callable(getattr(db, "state_fetchone")):
        return db.state_fetchone(sql, params)
    return db.fetchone(sql, params)


def _state_fetchall(db: Database, sql: str, params: Sequence[Any] = ()) -> List[Any]:
    if hasattr(db, "state_fetchall") and callable(getattr(db, "state_fetchall")):
        return db.state_fetchall(sql, params)
    return db.fetchall(sql, params)


def _ensure_engagement_tables(db: Database) -> None:
    if db.readonly:
        return
    with _state_write_ctx(db) as conn:
        for stmt in _ENGAGEMENTS_DDL.strip().split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)


def _shape_engagement(row: Any, artifacts: Optional[List[EngagementArtifactRecord]] = None) -> EngagementRecord:
    d: Dict[str, Any] = dict(row)
    scope_raw = d.get("scope_json")
    if "scope" not in d:
        if isinstance(scope_raw, str) and scope_raw.strip():
            try:
                d["scope"] = json.loads(scope_raw)
            except Exception:
                d["scope"] = scope_raw
        else:
            d["scope"] = []
    if "name" not in d and "title" in d:
        d["name"] = d["title"]
    if "title" not in d and "name" in d:
        d["title"] = d["name"]
    if artifacts is not None:
        d["artifacts"] = artifacts
        d["artifact_count"] = len(artifacts)
    else:
        d.setdefault("artifact_count", int(d.get("artifact_count") or 0))
    return d  # type: ignore[return-value]


def _shape_artifact(row: Any) -> EngagementArtifactRecord:
    d: Dict[str, Any] = dict(row)
    p_raw = d.get("payload_json")
    if "payload" not in d:
        if isinstance(p_raw, str) and p_raw.strip():
            try:
                d["payload"] = json.loads(p_raw)
            except Exception:
                d["payload"] = p_raw
        else:
            d["payload"] = None
    return d  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Triage Template Renderer & Deterministic Fallback
# ---------------------------------------------------------------------------


def _render_triage_template(
    *,
    template: str,
    title: str,
    description: str,
    program: Optional[str],
    verdict: Dict[str, Any],
    neighbors: Sequence[Dict[str, Any]],
    owasp_fixes: Sequence[Dict[str, Any]],
    prog_profile: Optional[Dict[str, Any]],
) -> str:
    """Render submission-ready Markdown disclosure draft in the selected platform template."""
    tpl = (template or "h1").strip().lower()
    b = verdict.get("estimated_bounty_usd") or {"min": 0, "median": 0, "max": 0}
    cwe = verdict.get("predicted_cwe") or "CWE-TBD"
    sev = str(verdict.get("predicted_severity") or "medium").upper()
    cls_id = str(verdict.get("predicted_class") or "OTHER")
    cls_name = str(verdict.get("predicted_class_name") or cls_id)
    prog_lbl = program or (prog_profile["program"] if prog_profile else "Target Program")
    steps_txt = (
        description.strip()
        if description and description.strip()
        else (
            "1. Identify the affected endpoint or input parameter.\n"
            "2. Submit the proof-of-concept request demonstrating the security boundary bypass.\n"
            "3. Observe the unauthorized response or state change."
        )
    )
    summary = str(verdict.get("verdict_summary") or f"Security vulnerability affecting {prog_lbl}.")
    checklist = [str(s) for s in (verdict.get("impact_strengthening_steps") or [])]

    def _remediation_lines() -> List[str]:
        if owasp_fixes:
            out: List[str] = []
            for fix in owasp_fixes[:3]:
                snip = (fix.get("snippet") or "").replace("\n", " ").strip()[:240]
                out.append(f"- **{fix.get('title') or fix.get('topic')}**: {snip}")
            return out
        return [
            "- Enforce server-side authorization and strict allowlist validation on untrusted inputs.",
            "- Add automated regression tests covering the exact exploit vector.",
        ]

    def _precedent_lines() -> List[str]:
        out: List[str] = []
        for n in neighbors[:4]:
            b_str = f", ${int(n['bounty_usd']):,}" if n.get("bounty_usd") else ""
            out.append(
                f"- **#{n['id']}** {n['title']} ({n.get('program') or 'unknown'}, {n.get('severity') or 'n/a'}{b_str})"
            )
        return out

    if tpl == "bugcrowd":
        priority_map = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3", "LOW": "P4", "NONE": "P5"}
        prio = priority_map.get(sev, "P3")
        lines = [
            f"# [Bugcrowd Submission] {title.strip()}",
            "",
            f"- **Target**: {prog_lbl}",
            f"- **VRT Category**: {cls_name} (`{cls_id}` / `{cwe}`)",
            f"- **Suggested Priority**: {prio} ({sev})",
            f"- **Empirical Payout Benchmark**: ${b['min']:,} - ${b['max']:,} (median ${b['median']:,})",
            f"- **Pre-Flight Signal**: Duplicate Risk {verdict.get('duplicate_risk', 0)}% | Informative Risk {verdict.get('informative_risk', 0)}%",
            "",
            "## Vulnerability Description",
            summary,
            "",
            "## Steps to Reproduce",
            steps_txt,
            "",
            "## Business & Security Impact",
            f"Exploitation of this {cls_name} (`{cwe}`) issue on **{prog_lbl}** yields **{prio} / {sev}** impact.",
            "",
            "## Pre-Submission Checklist",
            *[f"- [ ] {s}" for s in checklist],
            "",
            "## Remediation Guidance",
            *_remediation_lines(),
        ]
        if neighbors:
            lines.extend(["", "## Supporting Precedents", *_precedent_lines()])
        return "\n".join(lines).strip() + "\n"

    if tpl == "intigriti":
        lines = [
            f"# [Intigriti Report] {title.strip()}",
            "",
            f"**Domain / Program**: {prog_lbl}  ",
            f"**Vulnerability Type**: {cls_name} (`{cwe}`)  ",
            f"**Severity**: {sev}  ",
            f"**Estimated Reward Range**: ${b['min']:,} - ${b['max']:,} (median ${b['median']:,})",
            "",
            "## Description",
            summary,
            "",
            "## Proof of Concept",
            steps_txt,
            "",
            "## Impact",
            f"An attacker can leverage this {cls_name} (`{cwe}`) weakness against **{prog_lbl}** with **{sev}** impact.",
            "",
            "## Evidence Hardening Checklist",
            *[f"- [ ] {s}" for s in checklist],
            "",
            "## Recommended Fix",
            *_remediation_lines(),
        ]
        if neighbors:
            lines.extend(["", "## Local Disclosed Precedents", *_precedent_lines()])
        return "\n".join(lines).strip() + "\n"

    if tpl == "jira":
        lines = [
            f"# [SECURITY] {title.strip()}",
            "",
            "| Field | Value |",
            "| :--- | :--- |",
            f"| **Component / Target** | {prog_lbl} |",
            f"| **Issue Type** | Security Vulnerability |",
            f"| **Priority / Severity** | {sev} |",
            f"| **Classification** | {cls_name} (`{cls_id}` / `{cwe}`) |",
            f"| **Triage Signal** | Duplicate {verdict.get('duplicate_risk', 0)}% / Informative {verdict.get('informative_risk', 0)}% |",
            "",
            "## Problem Statement",
            summary,
            "",
            "## Reproduction Steps",
            steps_txt,
            "",
            "## Security Impact",
            f"Confirmed {cls_name} (`{cwe}`) exposure in **{prog_lbl}** rated **{sev}**.",
            "",
            "## Acceptance Criteria & Remediation",
            *_remediation_lines(),
            *[f"- [ ] {s}" for s in checklist],
        ]
        if neighbors:
            lines.extend(["", "## Reference Precedents", *_precedent_lines()])
        return "\n".join(lines).strip() + "\n"

    if tpl == "ghsa":
        lines = [
            f"# GitHub Security Advisory Draft: {title.strip()}",
            "",
            "### Summary",
            summary,
            "",
            "### Affected Component & Classification",
            f"- **Package / Target**: {prog_lbl}",
            f"- **Weakness**: `{cwe}` ({cls_name})",
            f"- **Severity**: **{sev}**",
            "",
            "### Technical Details & Proof of Concept",
            steps_txt,
            "",
            "### Impact",
            f"This {cls_name} (`{cwe}`) vulnerability enables **{sev}** security impact against **{prog_lbl}**.",
            "",
            "### Patches & Workarounds",
            *_remediation_lines(),
            "",
            "### Verification & Hardening Steps",
            *[f"- [ ] {s}" for s in checklist],
        ]
        if neighbors:
            lines.extend(["", "### References", *_precedent_lines()])
        return "\n".join(lines).strip() + "\n"

    # Default: HackerOne (`h1`)
    lines = [
        f"# {title.strip()}",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Program** | {prog_lbl} |",
        f"| **Vulnerability Class** | {cls_name} (`{cls_id}`) |",
        f"| **Weakness (CWE)** | `{cwe}` |",
        f"| **Proposed Severity** | **{sev}** |",
        f"| **Estimated Bounty Range** | ${b['min']:,} - ${b['max']:,} (median ${b['median']:,}) |",
        f"| **Pre-Flight Signal** | Duplicate Risk {verdict.get('duplicate_risk', 0)}% / Informative Risk {verdict.get('informative_risk', 0)}% |",
        "",
        "## Summary",
        summary,
        "",
        "## Technical Details & Steps to Reproduce",
        steps_txt,
        "",
        "## Security Impact",
        f"An attacker can exploit this {cls_name} (`{cwe}`) on **{prog_lbl}** with **{sev}** impact.",
        "",
        "## Impact-Strengthening Checklist (Before Submitting)",
        *[f"- [ ] {s}" for s in checklist],
        "",
        "## Recommended Remediation (OWASP CheatSheets)",
        *_remediation_lines(),
    ]
    if neighbors:
        lines.extend(["", "## Grounded Precedents (Local Corpus)", *_precedent_lines()])
    if prog_profile and prog_profile.get("often_rejected"):
        rej = ", ".join(
            f"{x['vuln_class']} ({x['informative_or_na']}/{x['of']})"
            for x in prog_profile["often_rejected"][:3]
        )
        lines.append(
            f"\n> **Program Rejection Watch**: {prog_profile['program']} frequently closes {rej} as Informative/N/A; emphasize concrete impact."
        )
    return "\n".join(lines).strip() + "\n"


def _run_deterministic_triage(
    rt: ToolRuntime,
    *,
    title: str,
    description: str,
    program: Optional[str] = None,
    weakness: Optional[str] = None,
    severity_claim: Optional[str] = None,
    template: str = "h1",
) -> TriageResult:
    """Offline heuristic pre-report triage requiring zero LLM weights."""
    from .engine.receipts import record_receipt

    t0 = time.perf_counter()
    query_text = f"{title} {description[:500]}".strip()

    prog_hits = (
        rt.search_engine.hybrid_search(
            query_text, scope="reports", mode="hybrid", program=program, limit=6
        ).get("results", [])
        if program
        else []
    )
    global_hits = rt.search_engine.hybrid_search(
        query_text, scope="reports", mode="hybrid", limit=8
    ).get("results", [])
    seen_ids = {h.get("id") for h in prog_hits}
    neighbors = (prog_hits + [h for h in global_hits if h.get("id") not in seen_ids])[:8]

    rejected_precedents: List[Dict[str, Any]] = []
    for st in ("duplicate", "informative", "na"):
        try:
            r = rt._search_reports(
                query=title[:120], program=program, status=st, in_writeups=True, limit=3
            )
            for item in (r.get("reports", []) + r.get("close", []))[:2]:
                rejected_precedents.append(item)
        except Exception:
            pass

    eff_weak = weakness or guess_weakness(title) or None
    cdef = class_of(eff_weak or title)
    bounties = sorted(float(h["bounty_usd"]) for h in neighbors if h.get("bounty_usd"))
    n_b = len(bounties)
    b_min = int(bounties[0]) if n_b else 0
    b_p25 = int(bounties[min(n_b - 1, int(round((n_b - 1) * 0.25)))]) if n_b else 0
    b_med = int(bounties[n_b // 2]) if n_b else 0
    b_p75 = int(bounties[min(n_b - 1, int(round((n_b - 1) * 0.75)))]) if n_b else 0
    b_max = int(bounties[-1]) if n_b else 0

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
    heur_dup = (
        min(95, int(round(top_sim * 100)))
        if top_sim > 0
        else (45 if any(x.get("status") == "Duplicate" for x in rejected_precedents) else 25)
    )
    heur_inf = (
        55 if any(x.get("status") in ("Informative", "N/A") for x in rejected_precedents) else 25
    )

    pred_sev = (severity_claim or "").lower().strip()
    if pred_sev not in ("none", "low", "medium", "high", "critical"):
        sev_votes = [
            str(n.get("severity") or "").lower().strip()
            for n in neighbors[:5]
            if str(n.get("severity") or "").lower().strip()
            in ("none", "low", "medium", "high", "critical")
        ]
        pred_sev = sev_votes[0] if sev_votes else "medium"

    pred_cwe = ""
    cwe_m = re.search(r"\b(CWE-\d{1,5})\b", f"{weakness or ''} {title} {description[:400]}", re.I)
    if cwe_m:
        pred_cwe = cwe_m.group(1).upper()
    else:
        try:
            from .core import taxonomy as tax_mod

            fn_cwe = getattr(tax_mod, "cwe_for_weakness", None)
            if callable(fn_cwe) and eff_weak:
                pred_cwe = str(fn_cwe(eff_weak) or "")
        except Exception:
            pred_cwe = ""

    steps = [
        "Include a minimal, deterministic reproduction script or raw HTTP request/response pair.",
        "Demonstrate concrete security impact against real user data or privilege boundaries.",
        "Differentiate root cause and affected endpoint from nearest disclosed reports.",
    ]
    verdict: Dict[str, Any] = {
        "mode": "deterministic",
        "template": template,
        "duplicate_risk": max(0, min(100, int(heur_dup))),
        "informative_risk": max(0, min(100, int(heur_inf))),
        "predicted_class": cdef.id,
        "predicted_class_name": cdef.name,
        "predicted_cwe": pred_cwe,
        "predicted_severity": pred_sev,
        "estimated_bounty_usd": {
            "min": b_min,
            "p25": b_p25,
            "median": b_med or ((b_min + b_max) // 2),
            "p75": b_p75 or b_max,
            "max": b_max,
        },
        "verdict_summary": (
            f"Deterministic heuristic triage classified this finding as {cdef.name} ({cdef.id}) "
            f"using {len(neighbors)} local corpus precedents (no local LLM required)."
        ),
        "impact_strengthening_steps": steps,
    }

    owasp_fixes: List[Dict[str, Any]] = []
    try:
        owasp_res = rt.search_engine.hybrid_search(
            f"{verdict['predicted_class_name']} {verdict['predicted_cwe']} {title[:120]}".strip(),
            scope="techniques",
            source="OWASP-CheatSheets",
            mode="hybrid",
            limit=3,
        )
        owasp_fixes = owasp_res.get("results", [])
    except Exception:
        owasp_fixes = []

    finding_draft_md = _render_triage_template(
        template=template,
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
        args={
            "title": title,
            "program": program,
            "weakness": weakness,
            "severity_claim": severity_claim,
            "template": template,
            "mode": "deterministic",
        },
        result=verdict,
        duration_ms=dur_ms,
        summary=verdict["verdict_summary"][:512],
    )

    return {
        **verdict,
        "finding_draft_md": finding_draft_md,
        "nearest_neighbors": neighbors,
        "rejected_precedents": rejected_precedents[:6],
        "program_profile": prog_profile,
        "receipt": receipt,
        "telemetry": {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "latency_ms": dur_ms,
            "decode_tok_per_sec": 0.0,
            "model": "deterministic-heuristic",
            "mode": "deterministic",
        },
    }  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# eBPF-Sentinel / Metamorph Compatibility Adapter + Local Diff Fallback
# ---------------------------------------------------------------------------


def _adapt_ecosystem_payload_to_nuclei(raw_bytes: bytes, fmt: str) -> str:
    """Translate eBPF-Sentinel or Metamorph JSON/JSONL into Nuclei JSONL if workflows lacks native parser."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("Empty input payload.")
    objs: List[Dict[str, Any]] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            if fmt == "metamorph":
                for kv in parsed.get("kev_and_cve_variants") or []:
                    if isinstance(kv, dict):
                        objs.append(kv)
                for ev in parsed.get("findings") or parsed.get("variants") or []:
                    if isinstance(ev, dict):
                        objs.append(ev)
                if not objs:
                    objs.append(parsed)
            else:
                for ev in parsed.get("alerts") or parsed.get("events") or parsed.get("detections") or []:
                    if isinstance(ev, dict):
                        objs.append(ev)
                if not objs:
                    objs.append(parsed)
        elif isinstance(parsed, list):
            objs = [x for x in parsed if isinstance(x, dict)]
    except json.JSONDecodeError:
        for ln in text.splitlines():
            s = ln.strip()
            if not s:
                continue
            item = json.loads(s)
            if isinstance(item, dict):
                objs.append(item)

    if not objs:
        raise ValueError(f"No findings parsed from {fmt} payload.")

    lines: List[str] = []
    for idx, o in enumerate(objs, 1):
        cve_id = str(o.get("cve_id") or o.get("cve") or "").strip().upper()
        cves = [cve_id] if cve_id.startswith("CVE-") else []
        if isinstance(o.get("cves"), list):
            for c in o["cves"]:
                cs = str(c).strip().upper()
                if cs.startswith("CVE-") and cs not in cves:
                    cves.append(cs)
        cwes: List[str] = []
        raw_cwe = o.get("cwe") or o.get("cwe_id")
        if isinstance(raw_cwe, str) and raw_cwe.strip():
            cwes.append(raw_cwe.strip().upper())
        elif isinstance(raw_cwe, list):
            cwes.extend(str(x).strip().upper() for x in raw_cwe if str(x).strip())

        rule = str(
            o.get("rule_id")
            or o.get("rule")
            or o.get("cve_id")
            or o.get("probe")
            or o.get("syscall")
            or f"{fmt}-{idx}"
        )
        title = str(
            o.get("title")
            or o.get("name")
            or o.get("message")
            or o.get("scenario")
            or o.get("description")
            or f"{fmt} event {rule}"
        )
        sev = str(o.get("severity") or o.get("level") or ("high" if o.get("kev") else "medium")).lower()
        host = str(
            o.get("target")
            or o.get("host")
            or o.get("comm")
            or o.get("process")
            or o.get("technology")
            or ""
        )
        desc = str(o.get("description") or o.get("detail") or o.get("command") or title)[:400]
        rec = {
            "template-id": rule,
            "host": host,
            "matched-at": host,
            "info": {
                "name": title,
                "severity": sev,
                "description": desc,
                "classification": {
                    "cve-id": cves,
                    "cwe-id": cwes,
                },
            },
        }
        lines.append(json.dumps(rec, ensure_ascii=False))
    return "\n".join(lines) + "\n"


def _finding_fingerprint(item: Dict[str, Any]) -> str:
    rule = str(item.get("rule_id") or item.get("title") or "").strip().lower()
    target = str(item.get("target") or "").strip().lower()
    cves = sorted(
        str(c).strip().upper()
        for c in (
            item.get("cves")
            or [ci.get("id") for ci in (item.get("cve_intelligence") or []) if isinstance(ci, dict) and ci.get("id")]
        )
        if c
    )
    raw = f"{rule}|{target}|{','.join(cves)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _finding_violates_policy(
    f: Dict[str, Any],
    *,
    policy: str,
    epss_threshold_pct: float,
) -> Tuple[bool, str]:
    kev = bool(f.get("kev_active"))
    epss = float(f.get("max_epss_percent") or 0.0)
    sev = str(f.get("effective_severity") or f.get("severity") or "info").lower()
    if policy == "none":
        return False, ""
    if policy == "kev":
        if kev or epss >= epss_threshold_pct:
            return True, "CISA KEV active or EPSS above threshold"
        return False, ""
    if policy in ("critical", "high", "medium", "low"):
        if _SEV_RANK.get(sev, 0) >= _SEV_RANK[policy] or kev:
            return True, f"severity={sev} meets/exceeds fail_on={policy}"
    return False, ""


def _diff_findings_local(
    base_enriched: Dict[str, Any],
    curr_enriched: Dict[str, Any],
    *,
    fail_on_new: bool = False,
    fail_on: str = "none",
    epss_threshold_pct: float = 50.0,
) -> DiffFindingsResult:
    policy = (fail_on or "none").strip().lower()
    if policy not in _VALID_FAIL_ON:
        raise ValueError(f"fail_on must be one of {', '.join(_VALID_FAIL_ON)} (got {fail_on!r}).")

    def _index_by_fp(findings: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        seen_counts: Dict[str, int] = {}
        for f in findings:
            base_fp = _finding_fingerprint(f)
            cnt = seen_counts.get(base_fp, 0)
            seen_counts[base_fp] = cnt + 1
            key = base_fp if cnt == 0 else f"{base_fp}#{cnt}"
            out[key] = dict(f)
        return out

    base_map = _index_by_fp(base_enriched.get("findings") or [])
    curr_map = _index_by_fp(curr_enriched.get("findings") or [])

    new_list: List[Dict[str, Any]] = []
    fixed_list: List[Dict[str, Any]] = []
    persisting_list: List[Dict[str, Any]] = []
    escalated_list: List[Dict[str, Any]] = []

    for fp, cf in curr_map.items():
        if fp not in base_map:
            entry = {**cf, "fingerprint": fp, "diff_status": "NEW"}
            new_list.append(entry)
        else:
            bf = base_map[fp]
            b_sev = _SEV_RANK.get(str(bf.get("effective_severity") or bf.get("severity") or "info").lower(), 0)
            c_sev = _SEV_RANK.get(str(cf.get("effective_severity") or cf.get("severity") or "info").lower(), 0)
            b_prio = _PRIORITY_ORDER.get(str(bf.get("priority") or "P3-INFO"), 9)
            c_prio = _PRIORITY_ORDER.get(str(cf.get("priority") or "P3-INFO"), 9)
            b_kev = bool(bf.get("kev_active"))
            c_kev = bool(cf.get("kev_active"))
            b_epss = float(bf.get("max_epss_percent") or 0.0)
            c_epss = float(cf.get("max_epss_percent") or 0.0)

            escalated = (
                c_sev > b_sev
                or c_prio < b_prio
                or (c_kev and not b_kev)
                or (c_epss - b_epss >= 10.0)
            )
            if escalated:
                reasons: List[str] = []
                if c_kev and not b_kev:
                    reasons.append("added_to_cisa_kev")
                if c_prio < b_prio:
                    reasons.append(f"priority:{bf.get('priority')}->{cf.get('priority')}")
                if c_sev > b_sev:
                    reasons.append(
                        f"severity:{bf.get('effective_severity') or bf.get('severity')}->{cf.get('effective_severity') or cf.get('severity')}"
                    )
                if c_epss - b_epss >= 10.0:
                    reasons.append(f"epss:{b_epss:.1f}%->{c_epss:.1f}%")
                entry = {
                    **cf,
                    "fingerprint": fp,
                    "diff_status": "ESCALATED",
                    "prev_severity": bf.get("effective_severity") or bf.get("severity"),
                    "prev_priority": bf.get("priority"),
                    "escalation_reasons": reasons,
                }
                escalated_list.append(entry)
            else:
                entry = {**cf, "fingerprint": fp, "diff_status": "PERSISTING"}
                persisting_list.append(entry)

    for fp, bf in base_map.items():
        if fp not in curr_map:
            entry = {**bf, "fingerprint": fp, "diff_status": "FIXED"}
            fixed_list.append(entry)

    policy_violations: List[Dict[str, Any]] = []
    if fail_on_new:
        candidates = new_list + escalated_list
        for item in candidates:
            if policy == "none":
                policy_violations.append(
                    {
                        "fingerprint": item["fingerprint"],
                        "diff_status": item["diff_status"],
                        "rule_id": item.get("rule_id"),
                        "title": item.get("title"),
                        "priority": item.get("priority"),
                        "severity": item.get("effective_severity") or item.get("severity"),
                        "target": item.get("target"),
                        "reason": f"net-new regression ({item['diff_status']})",
                    }
                )
            else:
                violated, reason = _finding_violates_policy(
                    item, policy=policy, epss_threshold_pct=epss_threshold_pct
                )
                if violated:
                    policy_violations.append(
                        {
                            "fingerprint": item["fingerprint"],
                            "diff_status": item["diff_status"],
                            "rule_id": item.get("rule_id"),
                            "title": item.get("title"),
                            "priority": item.get("priority"),
                            "severity": item.get("effective_severity") or item.get("severity"),
                            "target": item.get("target"),
                            "reason": f"{item['diff_status']}: {reason}",
                        }
                    )
    elif policy != "none":
        for item in list(curr_map.values()):
            violated, reason = _finding_violates_policy(
                item, policy=policy, epss_threshold_pct=epss_threshold_pct
            )
            if violated:
                policy_violations.append(
                    {
                        "rule_id": item.get("rule_id"),
                        "title": item.get("title"),
                        "priority": item.get("priority"),
                        "severity": item.get("effective_severity") or item.get("severity"),
                        "target": item.get("target"),
                        "reason": reason,
                    }
                )

    policy_passed = len(policy_violations) == 0
    summary = {
        "baseline_count": len(base_map),
        "current_count": len(curr_map),
        "new_count": len(new_list),
        "fixed_count": len(fixed_list),
        "persisting_count": len(persisting_list),
        "escalated_count": len(escalated_list),
        "fail_on": policy,
        "fail_on_new": bool(fail_on_new),
        "policy_passed": policy_passed,
        "policy_violation_count": len(policy_violations),
    }

    md_lines = [
        "# Boresight Finding Diff Report",
        "",
        f"- **Baseline**: {summary['baseline_count']} | **Current**: {summary['current_count']}",
        f"- **NEW**: {summary['new_count']} | **ESCALATED**: {summary['escalated_count']} | "
        f"**PERSISTING**: {summary['persisting_count']} | **FIXED**: {summary['fixed_count']}",
        f"- **Policy Gate** (`fail_on={policy}`, `fail_on_new={bool(fail_on_new)}`): "
        f"{'PASS' if policy_passed else f'FAIL ({len(policy_violations)} violations)'}",
    ]

    def _emit_section(heading: str, items: Sequence[Dict[str, Any]]) -> None:
        if not items:
            return
        md_lines.append(f"\n## {heading} ({len(items)})")
        for it in items:
            sev = str(it.get("effective_severity") or it.get("severity") or "info").upper()
            prio = str(it.get("priority") or "P3-INFO")
            tgt = f" `{it['target']}`" if it.get("target") else ""
            extra = ""
            if it.get("escalation_reasons"):
                extra = f" [{', '.join(it['escalation_reasons'])}]"
            md_lines.append(f"- **[{prio} / {sev}]** {it.get('title') or it.get('rule_id')}{tgt}{extra}")

    _emit_section("NEW", new_list)
    _emit_section("ESCALATED", escalated_list)
    _emit_section("PERSISTING", persisting_list)
    _emit_section("FIXED", fixed_list)

    return {
        "summary": summary,
        "new": new_list,
        "fixed": fixed_list,
        "persisting": persisting_list,
        "escalated": escalated_list,
        "baseline_summary": base_enriched.get("summary") or {},
        "current_summary": curr_enriched.get("summary") or {},
        "policy_passed": policy_passed,
        "policy_violations": policy_violations,
        "markdown": "\n".join(md_lines).strip() + "\n",
    }


# ---------------------------------------------------------------------------
# Receipt Verification & Key Rotation Helpers
# ---------------------------------------------------------------------------


def _normalize_receipt_verify(raw: Dict[str, Any], *, session_id: Optional[str]) -> ReceiptVerificationResult:
    ok_val = bool(raw.get("ok") if "ok" in raw else raw.get("chain_valid", False))
    broken = list(raw.get("broken") or raw.get("broken_ids") or [])
    broken_ids = list(raw.get("broken_ids") or broken)
    checked = int(raw.get("checked") if "checked" in raw else raw.get("count", 0))
    return {
        "ok": ok_val,
        "chain_valid": ok_val,
        "scope": str(raw.get("scope") or ("session" if session_id else "global")),
        "session_id": raw.get("session_id", session_id),
        "checked": checked,
        "count": checked,
        "broken": broken,
        "broken_ids": broken_ids,
        "key_ids": list(raw.get("key_ids") or []),
        **({"error": raw["error"]} if raw.get("error") else {}),
    }


def _load_keyring_bytes(key_path: Path) -> Dict[str, bytes]:
    keys: Dict[str, bytes] = {}
    keyring_path = key_path.with_name(".receipt_keys.json")
    if keyring_path.is_file():
        try:
            data = json.loads(keyring_path.read_text(encoding="utf-8"))
            entries = data.get("keys") if isinstance(data, dict) else None
            if isinstance(entries, dict):
                for kid, val in entries.items():
                    if isinstance(val, str):
                        keys[str(kid)] = bytes.fromhex(val)
                    elif isinstance(val, dict) and isinstance(val.get("key_hex"), str):
                        keys[str(kid)] = bytes.fromhex(val["key_hex"])
            elif isinstance(entries, list):
                for ent in entries:
                    if isinstance(ent, dict) and ent.get("key_id") and ent.get("key_hex"):
                        keys[str(ent["key_id"])] = bytes.fromhex(str(ent["key_hex"]))
        except Exception:
            pass
    if key_path.is_file():
        raw = key_path.read_bytes()
        if len(raw) >= 32:
            keys.setdefault("primary", raw[:32])
    return keys


def _verify_receipts_fallback(
    db: Database, *, session_id: Optional[str] = None
) -> ReceiptVerificationResult:
    from .engine import receipts as rcpt_mod

    settings = db.settings
    key_path = settings.receipt_key_path or (db.db_path.parent / ".receipt_key")
    try:
        if session_id:
            rows = _state_fetchall(
                db,
                "SELECT receipt_id, session_id, tool_name, args_sha256, result_sha256, "
                "prev_receipt_hmac, receipt_hmac, created_at "
                "FROM tool_receipts WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            )
        else:
            rows = _state_fetchall(
                db,
                "SELECT receipt_id, session_id, tool_name, args_sha256, result_sha256, "
                "prev_receipt_hmac, receipt_hmac, created_at "
                "FROM tool_receipts ORDER BY id ASC",
            )
    except sqlite3.OperationalError:
        return {
            "ok": True,
            "chain_valid": True,
            "scope": "session" if session_id else "global",
            "session_id": session_id,
            "checked": 0,
            "count": 0,
            "broken": [],
            "broken_ids": [],
            "key_ids": [],
        }

    if not rows:
        return {
            "ok": True,
            "chain_valid": True,
            "scope": "session" if session_id else "global",
            "session_id": session_id,
            "checked": 0,
            "count": 0,
            "broken": [],
            "broken_ids": [],
            "key_ids": [],
        }

    keys = _load_keyring_bytes(key_path)
    if not keys:
        return {
            "ok": False,
            "chain_valid": False,
            "scope": "session" if session_id else "global",
            "session_id": session_id,
            "checked": len(rows),
            "count": len(rows),
            "broken": ["receipt_key_missing"],
            "broken_ids": ["receipt_key_missing"],
            "key_ids": [],
            "error": "receipt key missing",
        }

    expected_prev_by_session: Dict[str, Optional[str]] = {}
    broken: List[str] = []
    used_key_ids: List[str] = []

    for r in rows:
        sid = r["session_id"]
        prev = r["prev_receipt_hmac"]
        if sid:
            exp_prev = expected_prev_by_session.get(sid)
            if (prev or None) != exp_prev:
                broken.append(f"{r['receipt_id']}:prev_mismatch")
            expected_prev_by_session[sid] = r["receipt_hmac"]

        payload = rcpt_mod._receipt_payload(
            r["receipt_id"],
            r["session_id"],
            r["tool_name"],
            r["args_sha256"],
            r["result_sha256"],
            prev,
            r["created_at"],
        )
        matched_kid: Optional[str] = None
        for kid, kbytes in keys.items():
            cand = rcpt_mod.hmac_sha256_hex(kbytes, payload, settings)
            if hmac.compare_digest(cand, r["receipt_hmac"]):
                matched_kid = kid
                break
        if matched_kid is None:
            broken.append(f"{r['receipt_id']}:hmac_mismatch")
        elif matched_kid not in used_key_ids:
            used_key_ids.append(matched_kid)

    return {
        "ok": len(broken) == 0,
        "chain_valid": len(broken) == 0,
        "scope": "session" if session_id else "global",
        "session_id": session_id,
        "checked": len(rows),
        "count": len(rows),
        "broken": broken,
        "broken_ids": broken,
        "key_ids": used_key_ids,
    }


def _rotate_key_fallback(db: Database, *, label: Optional[str] = None) -> ReceiptRotationResult:
    from .engine import receipts as rcpt_mod

    settings = db.settings
    key_path = settings.receipt_key_path or (db.db_path.parent / ".receipt_key")
    keyring_path = key_path.with_name(".receipt_keys.json")
    now = _now_iso()

    existing_entries: List[Dict[str, Any]] = []
    if keyring_path.is_file():
        try:
            loaded = json.loads(keyring_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("keys"), list):
                existing_entries = [e for e in loaded["keys"] if isinstance(e, dict)]
        except Exception:
            existing_entries = []

    previous_key_id: Optional[str] = None
    if key_path.is_file():
        cur_raw = key_path.read_bytes()[:32]
        if len(cur_raw) == 32:
            cur_hex = cur_raw.hex()
            found = next((e for e in existing_entries if e.get("key_hex") == cur_hex), None)
            if found:
                previous_key_id = str(found.get("key_id"))
            else:
                previous_key_id = f"k_{hashlib.sha256(cur_raw).hexdigest()[:12]}"
                existing_entries.append(
                    {"key_id": previous_key_id, "key_hex": cur_hex, "created_at": now, "status": "retired"}
                )

    for e in existing_entries:
        if e.get("status") == "active":
            e["status"] = "retired"

    new_key = secrets.token_bytes(32)
    new_key_id = f"k_{secrets.token_hex(6)}"
    if label:
        safe_lbl = re.sub(r"[^a-zA-Z0-9._-]+", "-", label.strip())[:32].strip("-")
        if safe_lbl:
            new_key_id = f"{new_key_id}_{safe_lbl}"

    existing_entries.append(
        {"key_id": new_key_id, "key_hex": new_key.hex(), "created_at": now, "status": "active"}
    )

    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_kr = keyring_path.with_name(keyring_path.name + ".tmp")
    fd_kr = os.open(str(tmp_kr), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(
            fd_kr,
            (
                json.dumps(
                    {"active_key_id": new_key_id, "updated_at": now, "keys": existing_entries},
                    indent=2,
                )
                + "\n"
            ).encode("utf-8"),
        )
    finally:
        os.close(fd_kr)
    os.replace(tmp_kr, keyring_path)
    try:
        os.chmod(keyring_path, 0o600)
    except OSError:
        pass

    tmp_k = key_path.with_name(key_path.name + ".tmp")
    fd_k = os.open(str(tmp_k), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd_k, new_key)
    finally:
        os.close(fd_k)
    os.replace(tmp_k, key_path)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    # Clear cached key so subsequent receipts sign with the newly rotated key immediately
    cached = getattr(rcpt_mod, "_CACHED_KEYS", None)
    if isinstance(cached, dict):
        cached.pop(str(key_path), None)

    return {
        "key_id": new_key_id,
        "previous_key_id": previous_key_id,
        "keyring_path": str(keyring_path),
        "key_count": len(existing_entries),
        "rotated_at": now,
    }


# ---------------------------------------------------------------------------
# Synchronous SDK: BoresightKB
# ---------------------------------------------------------------------------


class BoresightKB:
    """In-process Boresight knowledge base client (zero HTTP server required)."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        embedder_dir: Optional[str | Path] = None,
        state_db_path: Optional[str | Path] = None,
        readonly: bool = False,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.settings = settings or BoresightSettings.from_env(
            db_path=db_path, embedder_dir=embedder_dir
        )
        raw_state = (
            state_db_path
            if state_db_path is not None
            else (
                getattr(self.settings, "state_db_path", None)
                or os.environ.get("BORESIGHT_STATE_DB")
            )
        )
        self.state_db_path: Optional[Path] = (
            Path(raw_state).expanduser().resolve()
            if raw_state is not None and str(raw_state).strip()
            else None
        )
        if self.state_db_path is not None and hasattr(self.settings, "state_db_path"):
            try:
                setattr(self.settings, "state_db_path", self.state_db_path)
            except Exception:
                pass

        self.db = _call_supported(
            Database,
            self.settings.db_path,
            readonly=readonly,
            state_db_path=self.state_db_path,
            settings=self.settings,
        )
        self.search_engine = HybridSearchEngine(
            self.db, embedder_dir=self.settings.embedder_dir, settings=self.settings
        )
        self.subdomains = SubdomainStore(self.db)
        self.tools = ToolRuntime(self.db, self.search_engine, self.subdomains)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "BoresightKB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        record_audit: bool = False,
    ) -> Dict[str, Any]:
        return self.tools.execute(name, arguments or {}, caller="sdk", record_audit=record_audit)

    def list_classes(self) -> Dict[str, Any]:
        return self.tools.execute("boresight_list_classes", {}, caller="sdk", record_audit=False)["data"]

    def search_reports(
        self,
        query: Optional[str] = None,
        *,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        min_severity: Optional[str] = None,
        min_bounty: Optional[float] = None,
        status: Optional[str] = None,
        search_writeups: bool = False,
        sort: Optional[str] = None,
        limit: int = 10,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "query": query,
                "topic": topic,
                "program": program,
                "min_severity": min_severity,
                "min_bounty": min_bounty,
                "status": status,
                "search_writeups": search_writeups,
                "sort": sort,
                "limit": limit,
                "offset": offset,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_search_reports", args, caller="sdk", record_audit=False)["data"]

    def get_report(self, report_id: int, *, max_chars: int = 15000) -> Dict[str, Any]:
        return self.tools.execute(
            "boresight_get_report",
            {"id": int(report_id), "max_chars": max_chars},
            caller="sdk",
            record_audit=False,
        )["data"]

    def get_testing_playbook(
        self,
        topic: str,
        *,
        program: Optional[str] = None,
        limit: int = 5,
        excerpt_chars: int = 2500,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"topic": topic, "limit": limit, "excerpt_chars": excerpt_chars}
        if program:
            args["program"] = program
        return self.tools.execute("boresight_get_testing_playbook", args, caller="sdk", record_audit=False)["data"]

    def get_program_history(self, program: str, *, limit: int = 8) -> Dict[str, Any]:
        return self.tools.execute(
            "boresight_get_program_history",
            {"program": program, "limit": limit},
            caller="sdk",
            record_audit=False,
        )["data"]

    def find_bypasses(
        self,
        *,
        protection: Optional[str] = None,
        blocked_by: Optional[str] = None,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        limit: int = 5,
        excerpt_chars: int = 900,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "protection": protection,
                "blocked_by": blocked_by,
                "topic": topic,
                "program": program,
                "limit": limit,
                "excerpt_chars": excerpt_chars,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_find_bypasses", args, caller="sdk", record_audit=False)["data"]

    def find_payloads(
        self,
        *,
        topic: Optional[str] = None,
        need: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 4,
        excerpt_chars: int = 2200,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "topic": topic,
                "need": need,
                "source": source,
                "limit": limit,
                "excerpt_chars": excerpt_chars,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_find_payloads", args, caller="sdk", record_audit=False)["data"]

    def list_payload_topics(self, *, source: Optional[str] = None) -> Dict[str, Any]:
        topics = self.db.technique_topics(source=source)
        sources = self.db.technique_sources()
        return {
            "source": source,
            "total_topics": len(topics),
            "total_passages": sum(int(t["n"]) for t in topics),
            "sources": sources,
            "topics": topics,
        }

    def plan_tests(
        self,
        feature: str,
        *,
        program: Optional[str] = None,
        limit: int = 6,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {"feature": feature, "limit": limit}
        if program:
            args["program"] = program
        return self.tools.execute("boresight_plan_tests", args, caller="sdk", record_audit=False)["data"]

    def find_cves(
        self,
        technologies: Sequence[str],
        *,
        only_exploited: bool = False,
        min_severity: Optional[str] = None,
        limit: int = 8,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {
            "technologies": list(technologies),
            "only_exploited": only_exploited,
            "limit": limit,
        }
        if min_severity:
            args["min_severity"] = min_severity
        return self.tools.execute("boresight_find_cves", args, caller="sdk", record_audit=False)["data"]

    def get_cve(self, cve_id: str) -> Dict[str, Any]:
        return self.tools.execute("boresight_get_cve", {"id": cve_id}, caller="sdk", record_audit=False)["data"]

    def get_attack_surface(
        self,
        program: str,
        *,
        domain: Optional[str] = None,
        contains: Optional[str] = None,
        limit: int = 60,
        offset: int = 0,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "program": program,
                "domain": domain,
                "contains": contains,
                "limit": limit,
                "offset": offset,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_get_attack_surface", args, caller="sdk", record_audit=False)["data"]

    def hybrid_search(
        self,
        query: str,
        *,
        scope: str = "all",
        source: Optional[str] = None,
        mode: str = "hybrid",
        rrf_k: Optional[int] = None,
        alpha: Optional[float] = None,
        topic: Optional[str] = None,
        program: Optional[str] = None,
        min_severity: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 10,
    ) -> HybridSearchResult:
        return self.search_engine.hybrid_search(
            query,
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
        )  # type: ignore[return-value]

    def semantic_search(self, query: str, **kwargs: Any) -> HybridSearchResult:
        kwargs.setdefault("mode", "semantic")
        return self.hybrid_search(query, **kwargs)

    def similar_reports(self, report_id: int, *, limit: int = 8) -> Dict[str, Any]:
        if isinstance(report_id, bool) or int(report_id) <= 0:
            raise ValueError("report_id must be a positive integer")
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.search_engine.similar_reports(int(report_id), limit=limit)

    def semantic_map(
        self,
        *,
        include_lateral: bool = True,
        include_kev: bool = True,
    ) -> Dict[str, Any]:
        return self.search_engine.semantic_map(
            include_lateral=include_lateral, include_kev=include_kev
        )

    def semantic_neighbors(self, report_id: int, *, limit: int = 10) -> Dict[str, Any]:
        if isinstance(report_id, bool) or int(report_id) <= 0:
            raise ValueError("report_id must be a positive integer")
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.search_engine.semantic_neighbors(int(report_id), limit=limit)

    def program_matrix(self, *, limit: int = 120) -> Dict[str, Any]:
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.db.get_program_matrix(limit=limit)

    def cve_matrix(self, *, limit: int = 6000) -> Dict[str, Any]:
        if isinstance(limit, bool) or int(limit) < 1:
            raise ValueError("limit must be >= 1")
        return self.db.get_cve_matrix(limit=limit)

    def add_custom_doc(
        self,
        *,
        slug: str,
        title: str,
        content: str,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        severity: Optional[str] = None,
        tags: Optional[Sequence[str]] = None,
        source_path: Optional[str] = None,
        embed: bool = True,
    ) -> CustomDocRecord:
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot add custom docs.")
        doc = upsert_custom_doc(
            self.db,
            slug=slug,
            title=title,
            content=content,
            program=program,
            vuln_class=vuln_class,
            severity=severity,
            tags=tags,
            source_path=source_path,
        )
        embedded = False
        if embed and self.search_engine.embedder.available:
            try:
                embedded = self.search_engine.embed_custom_doc(doc)
            except Exception:
                embedded = False
        doc["embedded"] = embedded
        return doc  # type: ignore[return-value]

    def get_custom_doc(self, slug: str) -> Optional[CustomDocRecord]:
        return get_custom_doc(self.db, slug)  # type: ignore[return-value]

    def list_custom_docs(
        self,
        *,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        return list_custom_docs(
            self.db, program=program, vuln_class=vuln_class, q=q, limit=limit, offset=offset
        )

    def delete_custom_doc(self, slug: str) -> bool:
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot delete custom docs.")
        deleted = delete_custom_doc(self.db, slug)
        if deleted:
            self.search_engine.invalidate("custom_docs")
        return deleted

    def search_custom_docs(
        self,
        query: str = "",
        *,
        program: Optional[str] = None,
        vuln_class: Optional[str] = None,
        mode: str = "hybrid",
        limit: int = 10,
    ) -> Dict[str, Any]:
        args = {
            k: v
            for k, v in {
                "query": query,
                "program": program,
                "vuln_class": vuln_class,
                "mode": mode,
                "limit": limit,
            }.items()
            if v is not None
        }
        return self.tools.execute("boresight_search_custom_docs", args, caller="sdk", record_audit=False)["data"]

    def hunt_target(
        self,
        target: str,
        *,
        focus: Optional[str] = None,
        technologies: Optional[Sequence[str]] = None,
        limit: int = 8,
    ) -> HuntTargetResult:
        """Build a 1-shot offline Target Attack Dossier."""
        args: Dict[str, Any] = {"target": target, "limit": limit}
        if focus:
            args["focus"] = focus
        if technologies:
            args["technologies"] = list(technologies)
        return self.tools.execute("boresight_hunt_target", args, caller="sdk", record_audit=False)["data"]  # type: ignore[return-value]

    def enrich_findings(
        self,
        content: str | bytes,
        *,
        fmt: str = "auto",
        fail_on: str = "none",
        epss_threshold_pct: float = 50.0,
        limit: int = 3,
    ) -> EnrichFindingsResult:
        """Parse and enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, SBOM, eBPF-Sentinel, or Metamorph offline."""
        from .core.workflows import MAX_ENRICH_BYTES, enrich_findings as _enrich

        req_fmt = (fmt or "auto").strip().lower()
        try:
            return _enrich(
                self.tools,
                content,
                fmt=req_fmt,
                max_bytes=MAX_ENRICH_BYTES,
                limit=limit,
                fail_on=fail_on,
                epss_threshold_pct=epss_threshold_pct,
            )  # type: ignore[return-value]
        except ValueError as exc:
            if req_fmt in ("ebpf-sentinel", "metamorph") and "Unsupported format" in str(exc):
                raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
                adapted = _adapt_ecosystem_payload_to_nuclei(raw_bytes, req_fmt)
                res = _enrich(
                    self.tools,
                    adapted,
                    fmt="nuclei",
                    max_bytes=MAX_ENRICH_BYTES,
                    limit=limit,
                    fail_on=fail_on,
                    epss_threshold_pct=epss_threshold_pct,
                )
                res["format_detected"] = req_fmt
                if isinstance(res.get("summary"), dict):
                    res["summary"]["format_detected"] = req_fmt
                return res  # type: ignore[return-value]
            raise

    def _ensure_enriched_snapshot(
        self,
        item: str | bytes | Dict[str, Any],
        *,
        fmt: str,
        fail_on: str,
        epss_threshold_pct: float,
        limit: int,
    ) -> Dict[str, Any]:
        if isinstance(item, dict) and "findings" in item:
            return item
        if isinstance(item, (str, bytes)):
            txt = item.decode("utf-8", errors="replace") if isinstance(item, bytes) else item
            stripped = txt.lstrip()
            if stripped.startswith("{"):
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict) and isinstance(parsed.get("findings"), list) and isinstance(parsed.get("summary"), dict):
                        return parsed
                except json.JSONDecodeError:
                    pass
            return dict(
                self.enrich_findings(
                    item,
                    fmt=fmt,
                    fail_on=fail_on,
                    epss_threshold_pct=epss_threshold_pct,
                    limit=limit,
                )
            )
        raise TypeError("Expected str, bytes, or enriched findings dict")

    def diff_findings(
        self,
        baseline: str | bytes | Dict[str, Any],
        current: str | bytes | Dict[str, Any],
        *,
        fmt: str = "auto",
        fail_on_new: bool = False,
        fail_on: str = "none",
        epss_threshold_pct: float = 50.0,
        limit: int = 3,
    ) -> DiffFindingsResult:
        """Compare baseline vs current scanner outputs or enriched snapshots into NEW/FIXED/PERSISTING/ESCALATED."""
        from .core import workflows as wf_mod

        base_enr = self._ensure_enriched_snapshot(
            baseline, fmt=fmt, fail_on="none", epss_threshold_pct=epss_threshold_pct, limit=limit
        )
        curr_enr = self._ensure_enriched_snapshot(
            current, fmt=fmt, fail_on=fail_on, epss_threshold_pct=epss_threshold_pct, limit=limit
        )

        wf_diff = getattr(wf_mod, "diff_findings", None)
        if callable(wf_diff):
            try:
                sig = inspect.signature(wf_diff)
                pnames = list(sig.parameters.keys())
                if pnames and pnames[0] in ("rt", "tools"):
                    res = _call_supported(
                        wf_diff,
                        self.tools,
                        base_enr,
                        curr_enr,
                        fmt=fmt,
                        fail_on_new=fail_on_new,
                        fail_on=fail_on,
                        epss_threshold_pct=epss_threshold_pct,
                        limit=limit,
                    )
                else:
                    res = _call_supported(
                        wf_diff,
                        base_enr,
                        curr_enr,
                        fail_on_new=fail_on_new,
                        fail_on=fail_on,
                        epss_threshold_pct=epss_threshold_pct,
                    )
                if isinstance(res, dict) and "summary" in res:
                    policy = (fail_on or "none").strip().lower()
                    if policy not in _VALID_FAIL_ON:
                        raise ValueError(
                            f"fail_on must be one of {', '.join(_VALID_FAIL_ON)} (got {fail_on!r})."
                        )
                    res = dict(res)
                    summ = dict(res["summary"])
                    violations: List[Dict[str, Any]] = list(res.get("policy_violations") or [])
                    if fail_on_new and policy != "none":
                        violations = []
                        for item in list(res.get("new") or []) + list(res.get("escalated") or []):
                            violated, reason = _finding_violates_policy(
                                item, policy=policy, epss_threshold_pct=epss_threshold_pct
                            )
                            if violated:
                                violations.append(
                                    {
                                        "rule_id": item.get("rule_id"),
                                        "title": item.get("title"),
                                        "priority": item.get("priority"),
                                        "severity": item.get("effective_severity") or item.get("severity"),
                                        "target": item.get("target"),
                                        "reason": reason,
                                    }
                                )
                        summ["policy_passed"] = len(violations) == 0
                    elif not fail_on_new and policy != "none":
                        violations = []
                        for item in list(curr_enr.get("findings") or []):
                            violated, reason = _finding_violates_policy(
                                item, policy=policy, epss_threshold_pct=epss_threshold_pct
                            )
                            if violated:
                                violations.append(
                                    {
                                        "rule_id": item.get("rule_id"),
                                        "title": item.get("title"),
                                        "priority": item.get("priority"),
                                        "severity": item.get("effective_severity") or item.get("severity"),
                                        "target": item.get("target"),
                                        "reason": reason,
                                    }
                                )
                        summ["policy_passed"] = len(violations) == 0
                    elif fail_on_new and not violations:
                        for item in list(res.get("new") or []) + list(res.get("escalated") or []):
                            violations.append(
                                {
                                    "rule_id": item.get("rule_id"),
                                    "title": item.get("title"),
                                    "priority": item.get("priority"),
                                    "severity": item.get("effective_severity") or item.get("severity"),
                                    "target": item.get("target"),
                                    "reason": "net-new or escalated regression",
                                }
                            )
                    summ.setdefault("fail_on", policy)
                    summ.setdefault("fail_on_new", bool(fail_on_new))
                    summ["policy_violation_count"] = len(violations)
                    res["summary"] = summ
                    res["policy_passed"] = bool(summ.get("policy_passed", len(violations) == 0))
                    res["policy_violations"] = violations
                    res.setdefault("baseline_summary", base_enr.get("summary") or {})
                    res.setdefault("current_summary", curr_enr.get("summary") or {})
                    return res  # type: ignore[return-value]
            except ValueError:
                raise
            except Exception:
                pass

        return _diff_findings_local(
            base_enr,
            curr_enr,
            fail_on_new=fail_on_new,
            fail_on=fail_on,
            epss_threshold_pct=epss_threshold_pct,
        )

    def triage(
        self,
        title: str,
        description: str = "",
        *,
        program: Optional[str] = None,
        weakness: Optional[str] = None,
        severity_claim: Optional[str] = None,
        template: str = "h1",
        engagement: Optional[str] = None,
        use_llm: bool = True,
        max_tokens: int = 512,
    ) -> TriageResult:
        """Pre-submission finding triage; automatically runs in deterministic mode when LLM is unavailable."""
        tpl = (template or "h1").strip().lower()
        if tpl not in VALID_TRIAGE_TEMPLATES:
            raise ValueError(
                f"Invalid triage template {template!r}. Expected one of: {', '.join(VALID_TRIAGE_TEMPLATES)}."
            )

        from .engine import agent as agent_mod

        run_triage_fn = agent_mod.run_triage
        sig = inspect.signature(run_triage_fn)
        supports_template = "template" in sig.parameters

        if not use_llm:
            if supports_template:
                try:
                    out = _run_coro_sync(
                        _call_supported(
                            run_triage_fn,
                            self.tools,
                            None,
                            title=title,
                            description=description,
                            program=program,
                            weakness=weakness,
                            severity_claim=severity_claim,
                            template=tpl,
                            engagement=engagement,
                            max_tokens=max_tokens,
                        )
                    )
                    out.setdefault("mode", "deterministic")
                    out.setdefault("template", tpl)
                    return out  # type: ignore[return-value]
                except Exception:
                    pass
            return _run_deterministic_triage(
                self.tools,
                title=title,
                description=description,
                program=program,
                weakness=weakness,
                severity_claim=severity_claim,
                template=tpl,
            )

        from .engine.asmie_runtime import AsmieRuntime

        llm = AsmieRuntime(self.settings)
        try:
            if llm.available:
                out = _run_coro_sync(
                    _call_supported(
                        run_triage_fn,
                        self.tools,
                        llm,
                        title=title,
                        description=description,
                        program=program,
                        weakness=weakness,
                        severity_claim=severity_claim,
                        template=tpl,
                        engagement=engagement,
                        max_tokens=max_tokens,
                    )
                )
                out.setdefault("mode", "llm")
                out.setdefault("template", tpl)
                if not supports_template and tpl != "h1":
                    out["finding_draft_md"] = _render_triage_template(
                        template=tpl,
                        title=title,
                        description=description,
                        program=program,
                        verdict=out,
                        neighbors=out.get("nearest_neighbors") or [],
                        owasp_fixes=[],
                        prog_profile=out.get("program_profile"),
                    )
                return out  # type: ignore[return-value]

            # LLM unavailable: delegate to wave1 run_triage if it supports deterministic mode, else local fallback
            if supports_template:
                try:
                    out = _run_coro_sync(
                        _call_supported(
                            run_triage_fn,
                            self.tools,
                            llm,
                            title=title,
                            description=description,
                            program=program,
                            weakness=weakness,
                            severity_claim=severity_claim,
                            template=tpl,
                            engagement=engagement,
                            max_tokens=max_tokens,
                        )
                    )
                    out.setdefault("mode", "deterministic")
                    out.setdefault("template", tpl)
                    return out  # type: ignore[return-value]
                except Exception:
                    pass

            return _run_deterministic_triage(
                self.tools,
                title=title,
                description=description,
                program=program,
                weakness=weakness,
                severity_claim=severity_claim,
                template=tpl,
            )
        finally:
            llm.close()

    def ask(
        self,
        question: str,
        *,
        program: Optional[str] = None,
        topic: Optional[str] = None,
        scope: str = "all",
        mode: str = "hybrid",
        limit: int = 6,
        max_tokens: int = 512,
        temperature: float = 0.15,
    ) -> AskResult:
        """Ask the local ASMIE analyst a grounded security question."""
        from .engine.agent import run_ask_sync_payload
        from .engine.asmie_runtime import AsmieRuntime

        llm = AsmieRuntime(self.settings)
        try:
            payload = _run_coro_sync(
                run_ask_sync_payload(
                    self.tools,
                    llm,
                    question=question,
                    program=program,
                    topic=topic,
                    scope=scope,
                    mode=mode,
                    limit=limit,
                    max_tokens=max_tokens,
                    temperature=temperature,
                )
            )
            return payload  # type: ignore[return-value]
        finally:
            llm.close()

    def verify_receipts(self, session_id: Optional[str] = None) -> ReceiptVerificationResult:
        """Verify HMAC-SHA256 tool receipt chain globally or for a specific session."""
        from .engine import receipts as rcpt_mod

        ledger_cls = getattr(rcpt_mod, "ReceiptLedger", None)
        if ledger_cls is not None:
            try:
                raw = _call_supported(ledger_cls(self.db).verify_chain, session_id=session_id)
                if isinstance(raw, dict):
                    return _normalize_receipt_verify(raw, session_id=session_id)
            except Exception:
                pass

        verify_chain_fn = getattr(rcpt_mod, "verify_chain", None)
        if callable(verify_chain_fn):
            try:
                raw = _call_supported(verify_chain_fn, self.db, session_id=session_id)
                if isinstance(raw, dict):
                    return _normalize_receipt_verify(raw, session_id=session_id)
            except Exception:
                pass

        return _verify_receipts_fallback(self.db, session_id=session_id)

    def rotate_receipt_key(self, *, label: Optional[str] = None) -> ReceiptRotationResult:
        """Rotate the local HMAC receipt signing key while retaining prior keys for verification."""
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot rotate receipt key.")
        from .engine import receipts as rcpt_mod

        ledger_cls = getattr(rcpt_mod, "ReceiptLedger", None)
        if ledger_cls is not None and hasattr(ledger_cls, "rotate_key"):
            raw = _call_supported(ledger_cls(self.db).rotate_key, label=label)
            if isinstance(raw, dict):
                return raw  # type: ignore[return-value]

        rotate_fn = getattr(rcpt_mod, "rotate_key", None)
        if callable(rotate_fn):
            key_path = self.settings.receipt_key_path or (self.db.db_path.parent / ".receipt_key")
            raw = _call_supported(rotate_fn, key_path, db=self.db, label=label)
            if isinstance(raw, dict):
                return raw  # type: ignore[return-value]

        return _rotate_key_fallback(self.db, label=label)

    # -----------------------------------------------------------------------
    # Engagement Helpers
    # -----------------------------------------------------------------------

    def create_engagement(
        self,
        slug: str,
        name: str,
        *,
        target: Optional[str] = None,
        program: Optional[str] = None,
        scope: Optional[Any] = None,
        status: str = "active",
        notes: Optional[str] = None,
    ) -> EngagementRecord:
        """Create or update an assessment engagement workspace."""
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot create engagements.")
        clean_slug = normalize_slug(slug)
        clean_name = (name or "").strip() or clean_slug
        scope_json = (
            scope
            if isinstance(scope, str)
            else json.dumps(scope if scope is not None else [], ensure_ascii=False)
        )

        upsert_fn = getattr(self.db, "upsert_engagement", None)
        if callable(upsert_fn):
            raw = _call_supported(
                upsert_fn,
                slug=clean_slug,
                name=clean_name,
                target=target,
                program=program,
                scope=scope,
                scope_json=scope_json,
                status=status,
                notes=notes,
            )
            if isinstance(raw, dict):
                return _shape_engagement(raw)

        _ensure_engagement_tables(self.db)
        now = _now_iso()
        with _state_write_ctx(self.db) as conn:
            conn.execute(
                """
                INSERT INTO engagements (slug, name, target, program, scope_json, status, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    name = excluded.name,
                    target = COALESCE(excluded.target, engagements.target),
                    program = COALESCE(excluded.program, engagements.program),
                    scope_json = excluded.scope_json,
                    status = excluded.status,
                    notes = COALESCE(excluded.notes, engagements.notes),
                    updated_at = excluded.updated_at
                """,
                (
                    clean_slug,
                    clean_name,
                    target.strip() if isinstance(target, str) and target.strip() else None,
                    program.strip() if isinstance(program, str) and program.strip() else None,
                    scope_json,
                    (status or "active").strip().lower(),
                    notes,
                    now,
                    now,
                ),
            )
        rec = self.get_engagement(clean_slug)
        assert rec is not None
        return rec

    def list_engagements(
        self,
        *,
        status: Optional[str] = None,
        program: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """List assessment engagements with artifact counts."""
        list_fn = getattr(self.db, "list_engagements", None)
        if callable(list_fn):
            raw = _call_supported(
                list_fn, status=status, program=program, limit=limit, offset=offset
            )
            if isinstance(raw, dict) and "engagements" in raw:
                return {
                    "total": int(raw.get("total", len(raw["engagements"]))),
                    "engagements": [_shape_engagement(e) for e in raw["engagements"]],
                }
            if isinstance(raw, list):
                shaped = [_shape_engagement(e) for e in raw]
                return {"total": len(shaped), "engagements": shaped}

        lim = min(max(int(limit or 50), 1), 200)
        off = max(int(offset or 0), 0)
        where: List[str] = []
        args: List[Any] = []
        if status and status.strip():
            where.append("lower(e.status) = lower(?)")
            args.append(status.strip())
        if program and program.strip():
            where.append("lower(e.program) = lower(?)")
            args.append(program.strip())
        w_sql = ("WHERE " + " AND ".join(where)) if where else ""
        try:
            total = int(
                _state_fetchone(self.db, f"SELECT COUNT(*) AS n FROM engagements e {w_sql}", tuple(args))["n"]
            )
            rows = _state_fetchall(
                self.db,
                f"SELECT e.*, (SELECT COUNT(*) FROM engagement_artifacts a WHERE a.engagement_slug = e.slug) AS artifact_count "
                f"FROM engagements e {w_sql} ORDER BY e.updated_at DESC, e.id DESC LIMIT ? OFFSET ?",
                tuple(args + [lim, off]),
            )
        except sqlite3.OperationalError:
            return {"total": 0, "engagements": []}
        return {"total": total, "engagements": [_shape_engagement(r) for r in rows]}

    def get_engagement(self, slug: str) -> Optional[EngagementRecord]:
        """Fetch an engagement and all of its pinned artifacts."""
        get_fn = getattr(self.db, "get_engagement", None)
        if callable(get_fn):
            raw = get_fn(slug)
            if raw is None:
                return None
            if isinstance(raw, dict):
                arts_raw = raw.get("artifacts")
                if arts_raw is None:
                    list_arts = getattr(self.db, "list_engagement_artifacts", None)
                    arts_raw = list_arts(slug) if callable(list_arts) else []
                arts = [_shape_artifact(a) for a in (arts_raw or [])]
                return _shape_engagement(raw, artifacts=arts)

        try:
            row = _state_fetchone(self.db, "SELECT * FROM engagements WHERE slug = ?", (slug,))
            if not row:
                return None
            art_rows = _state_fetchall(
                self.db,
                "SELECT * FROM engagement_artifacts WHERE engagement_slug = ? ORDER BY id DESC",
                (slug,),
            )
            arts = [_shape_artifact(a) for a in art_rows]
            return _shape_engagement(row, artifacts=arts)
        except sqlite3.OperationalError:
            return None

    def pin_engagement_artifact(
        self,
        slug: str,
        kind: str,
        title: str,
        payload: Any = None,
        *,
        ref_id: Optional[str] = None,
        content_md: Optional[str] = None,
    ) -> EngagementArtifactRecord:
        """Pin a hunt dossier, enrich result, triage draft, note, or custom artifact to an engagement."""
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot pin engagement artifacts.")
        clean_slug = normalize_slug(slug)
        if self.get_engagement(clean_slug) is None:
            raise KeyError(f"Engagement not found: {clean_slug}")

        payload_json = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False, default=str)
            if payload is not None
            else None
        )
        hash_src = (content_md or payload_json or title).encode("utf-8")
        digest = hashlib.sha256(hash_src).hexdigest()

        add_fn = getattr(self.db, "add_engagement_artifact", None)
        if callable(add_fn):
            raw = _call_supported(
                add_fn,
                clean_slug,
                kind=kind,
                title=title,
                ref_id=ref_id,
                payload=payload,
                payload_json=payload_json,
                content_md=content_md,
                content_sha256=digest,
            )
            if isinstance(raw, dict):
                return _shape_artifact(raw)

        _ensure_engagement_tables(self.db)
        now = _now_iso()
        with _state_write_ctx(self.db) as conn:
            cur = conn.execute(
                """
                INSERT INTO engagement_artifacts (
                    engagement_slug, kind, title, ref_id, payload_json, content_md, content_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (clean_slug, kind.strip(), title.strip(), ref_id, payload_json, content_md, digest, now),
            )
            art_id = int(cur.lastrowid)
            conn.execute("UPDATE engagements SET updated_at = ? WHERE slug = ?", (now, clean_slug))
        row = _state_fetchone(self.db, "SELECT * FROM engagement_artifacts WHERE id = ?", (art_id,))
        assert row is not None
        return _shape_artifact(row)

    def delete_engagement(self, slug: str) -> bool:
        """Delete an engagement and cascade-delete its pinned artifacts."""
        if self.db.readonly:
            raise PermissionError("BoresightKB is opened in read-only mode; cannot delete engagements.")
        del_fn = getattr(self.db, "delete_engagement", None)
        if callable(del_fn):
            return bool(del_fn(slug))
        try:
            with _state_write_ctx(self.db) as conn:
                cur = conn.execute("DELETE FROM engagements WHERE slug = ?", (slug,))
                return cur.rowcount > 0
        except sqlite3.OperationalError:
            return False

    def graph(self) -> Dict[str, Any]:
        return self.db.get_graph()

    def attack_chains(self, *, limit: int = 60) -> Dict[str, Any]:
        return self.db.get_attack_chains(limit=limit)

    def ingest_status(self) -> Dict[str, Any]:
        return self.db.ingest_status()


# ---------------------------------------------------------------------------
# Asynchronous SDK Wrapper: AsyncBoresightKB
# ---------------------------------------------------------------------------


class AsyncBoresightKB:
    """Async wrapper over `BoresightKB` offloading blocking SQLite/ONNX/ASMIE calls via `asyncio.to_thread`."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        embedder_dir: Optional[str | Path] = None,
        state_db_path: Optional[str | Path] = None,
        readonly: bool = False,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self._init_kwargs: Dict[str, Any] = {
            "db_path": db_path,
            "embedder_dir": embedder_dir,
            "state_db_path": state_db_path,
            "readonly": readonly,
            "settings": settings,
        }
        self._kb: Optional[BoresightKB] = None

    def _ensure_kb(self) -> BoresightKB:
        if self._kb is None:
            self._kb = BoresightKB(**self._init_kwargs)
        return self._kb

    @property
    def sync_kb(self) -> BoresightKB:
        return self._ensure_kb()

    @property
    def db(self) -> Database:
        return self._ensure_kb().db

    @property
    def settings(self) -> BoresightSettings:
        return self._ensure_kb().settings

    @property
    def tools(self) -> ToolRuntime:
        return self._ensure_kb().tools

    async def open(self) -> "AsyncBoresightKB":
        if self._kb is None:
            self._kb = await asyncio.to_thread(lambda: BoresightKB(**self._init_kwargs))
        return self

    async def close(self) -> None:
        if self._kb is not None:
            kb = self._kb
            self._kb = None
            await asyncio.to_thread(kb.close)

    async def __aenter__(self) -> "AsyncBoresightKB":
        return await self.open()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def _run(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        kb = self._ensure_kb()
        fn = getattr(kb, method_name)
        return await asyncio.to_thread(lambda: fn(*args, **kwargs))

    async def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        record_audit: bool = False,
    ) -> Dict[str, Any]:
        return await self._run("call_tool", name, arguments, record_audit=record_audit)

    async def list_classes(self) -> Dict[str, Any]:
        return await self._run("list_classes")

    async def search_reports(self, query: Optional[str] = None, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("search_reports", query, **kwargs)

    async def get_report(self, report_id: int, *, max_chars: int = 15000) -> Dict[str, Any]:
        return await self._run("get_report", report_id, max_chars=max_chars)

    async def get_testing_playbook(self, topic: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("get_testing_playbook", topic, **kwargs)

    async def get_program_history(self, program: str, *, limit: int = 8) -> Dict[str, Any]:
        return await self._run("get_program_history", program, limit=limit)

    async def find_bypasses(self, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("find_bypasses", **kwargs)

    async def find_payloads(self, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("find_payloads", **kwargs)

    async def list_payload_topics(self, *, source: Optional[str] = None) -> Dict[str, Any]:
        return await self._run("list_payload_topics", source=source)

    async def plan_tests(self, feature: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("plan_tests", feature, **kwargs)

    async def find_cves(self, technologies: Sequence[str], **kwargs: Any) -> Dict[str, Any]:
        return await self._run("find_cves", technologies, **kwargs)

    async def get_cve(self, cve_id: str) -> Dict[str, Any]:
        return await self._run("get_cve", cve_id)

    async def get_attack_surface(self, program: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("get_attack_surface", program, **kwargs)

    async def hybrid_search(self, query: str, **kwargs: Any) -> HybridSearchResult:
        return await self._run("hybrid_search", query, **kwargs)

    async def semantic_search(self, query: str, **kwargs: Any) -> HybridSearchResult:
        return await self._run("semantic_search", query, **kwargs)

    async def similar_reports(self, report_id: int, *, limit: int = 8) -> Dict[str, Any]:
        return await self._run("similar_reports", report_id, limit=limit)

    async def semantic_map(
        self, *, include_lateral: bool = True, include_kev: bool = True
    ) -> Dict[str, Any]:
        return await self._run(
            "semantic_map", include_lateral=include_lateral, include_kev=include_kev
        )

    async def semantic_neighbors(self, report_id: int, *, limit: int = 10) -> Dict[str, Any]:
        return await self._run("semantic_neighbors", report_id, limit=limit)

    async def program_matrix(self, *, limit: int = 120) -> Dict[str, Any]:
        return await self._run("program_matrix", limit=limit)

    async def cve_matrix(self, *, limit: int = 6000) -> Dict[str, Any]:
        return await self._run("cve_matrix", limit=limit)

    async def add_custom_doc(self, **kwargs: Any) -> CustomDocRecord:
        return await self._run("add_custom_doc", **kwargs)

    async def get_custom_doc(self, slug: str) -> Optional[CustomDocRecord]:
        return await self._run("get_custom_doc", slug)

    async def list_custom_docs(self, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("list_custom_docs", **kwargs)

    async def delete_custom_doc(self, slug: str) -> bool:
        return await self._run("delete_custom_doc", slug)

    async def search_custom_docs(self, query: str = "", **kwargs: Any) -> Dict[str, Any]:
        return await self._run("search_custom_docs", query, **kwargs)

    async def hunt_target(self, target: str, **kwargs: Any) -> HuntTargetResult:
        return await self._run("hunt_target", target, **kwargs)

    async def enrich_findings(self, content: str | bytes, **kwargs: Any) -> EnrichFindingsResult:
        return await self._run("enrich_findings", content, **kwargs)

    async def diff_findings(
        self,
        baseline: str | bytes | Dict[str, Any],
        current: str | bytes | Dict[str, Any],
        **kwargs: Any,
    ) -> DiffFindingsResult:
        return await self._run("diff_findings", baseline, current, **kwargs)

    async def triage(self, title: str, description: str = "", **kwargs: Any) -> TriageResult:
        return await self._run("triage", title, description, **kwargs)

    async def ask(self, question: str, **kwargs: Any) -> AskResult:
        return await self._run("ask", question, **kwargs)

    async def verify_receipts(
        self, session_id: Optional[str] = None
    ) -> ReceiptVerificationResult:
        return await self._run("verify_receipts", session_id=session_id)

    async def rotate_receipt_key(self, *, label: Optional[str] = None) -> ReceiptRotationResult:
        return await self._run("rotate_receipt_key", label=label)

    async def create_engagement(self, slug: str, name: str, **kwargs: Any) -> EngagementRecord:
        return await self._run("create_engagement", slug, name, **kwargs)

    async def list_engagements(self, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("list_engagements", **kwargs)

    async def get_engagement(self, slug: str) -> Optional[EngagementRecord]:
        return await self._run("get_engagement", slug)

    async def pin_engagement_artifact(
        self, slug: str, kind: str, title: str, payload: Any = None, **kwargs: Any
    ) -> EngagementArtifactRecord:
        return await self._run("pin_engagement_artifact", slug, kind, title, payload, **kwargs)

    async def delete_engagement(self, slug: str) -> bool:
        return await self._run("delete_engagement", slug)

    async def graph(self) -> Dict[str, Any]:
        return await self._run("graph")

    async def attack_chains(self, *, limit: int = 60) -> Dict[str, Any]:
        return await self._run("attack_chains", limit=limit)

    async def ingest_status(self) -> Dict[str, Any]:
        return await self._run("ingest_status")
