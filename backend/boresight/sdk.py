"""Zero-server in-process Python SDK (`BoresightKB` and `AsyncBoresightKB`).

Embeds the entire Boresight SQLite + FTS5 + Int8 vector + custom-docs +
engagements + receipts KB directly from a single `.db` file without starting
an HTTP server. Strictly offline (never imports `boresight.models`).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import inspect
import io
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence, Tuple, TypedDict

from . import __version__
from .config import BoresightSettings
from .core.custom_docs import (
    delete_custom_doc,
    get_custom_doc,
    list_custom_docs,
    normalize_slug,
    upsert_custom_doc,
)
from .core.cves import compute_cvss_base_score
from .core.db import Database
from .core.ecosystem import VALID_ECOSYSTEM_TARGETS, normalize_target
from .core.subdomains import SubdomainStore
from .core.tools import ToolRuntime
from .engine.embeddings import HybridSearchEngine

VALID_TRIAGE_TEMPLATES: Tuple[str, ...] = ("h1", "bugcrowd", "intigriti", "jira", "ghsa")
_ATTACK_TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CWE_ID_RE = re.compile(r"\bCWE-\d+\b", re.I)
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
    "VALID_ECOSYSTEM_TARGETS",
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
# Ecosystem Schema Validator & Offline Evidence Bundle Helpers
# ---------------------------------------------------------------------------


def _cvss_severity_band(score: Optional[float]) -> str:
    if score is None:
        return "unscored"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"


def _clip_line(text: str, n: int = 180) -> str:
    clean = " ".join((text or "").split())
    return (clean[:n] + "...") if len(clean) > n else clean


def _schema_check_type(val: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_schema_check_type(val, t) for t in expected)
    if expected == "object":
        return isinstance(val, dict)
    if expected == "array":
        return isinstance(val, list)
    if expected == "string":
        return isinstance(val, str)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "null":
        return val is None
    return True


def _validate_json_schema_basic(payload: Any, schema: Dict[str, Any], path: str = "$") -> None:
    """Zero-extra-dep Draft 2020-12 validator for Boresight ecosystem contract schemas."""
    if "const" in schema and payload != schema["const"]:
        raise ValueError(f"{path}: expected const {schema['const']!r}, got {payload!r}")
    if "type" in schema and not _schema_check_type(payload, schema["type"]):
        raise ValueError(f"{path}: expected type {schema['type']}, got {type(payload).__name__}")
    if isinstance(payload, str):
        if "minLength" in schema and len(payload) < int(schema["minLength"]):
            raise ValueError(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], payload):
            raise ValueError(f"{path}: {payload!r} does not match pattern {schema['pattern']!r}")
    if isinstance(payload, (int, float)) and not isinstance(payload, bool):
        if "minimum" in schema and payload < schema["minimum"]:
            raise ValueError(f"{path}: {payload} < minimum {schema['minimum']}")
        if "maximum" in schema and payload > schema["maximum"]:
            raise ValueError(f"{path}: {payload} > maximum {schema['maximum']}")
    if isinstance(payload, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in payload:
                raise ValueError(f"{path}: missing required key {req!r}")
        addl = schema.get("additionalProperties", True)
        for k, v in payload.items():
            if k in props:
                _validate_json_schema_basic(v, props[k], f"{path}.{k}")
            elif addl is False:
                raise ValueError(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                _validate_json_schema_basic(v, addl, f"{path}.{k}")
    if isinstance(payload, list):
        if "minItems" in schema and len(payload) < int(schema["minItems"]):
            raise ValueError(f"{path}: array shorter than minItems {schema['minItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(payload):
                _validate_json_schema_basic(item, item_schema, f"{path}[{idx}]")


def _render_bundle_verify_script() -> str:
    return '''#!/usr/bin/env python3
"""Standalone zero-dependency verifier for Boresight offline engagement evidence bundles."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    root = Path(__file__).resolve().parent
    sums_path = root / "SHA256SUMS"
    sig_path = root / "bundle_signature.json"
    if not sums_path.is_file():
        print("FAIL: SHA256SUMS missing", file=sys.stderr)
        return 1

    checked = 0
    errors = []
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"malformed SHA256SUMS line: {line}")
            continue
        expected_hex, rel_name = parts[0].lower(), parts[1].lstrip("*").strip()
        target = (root / rel_name).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            errors.append(f"path escape: {rel_name}")
            continue
        if not target.is_file():
            errors.append(f"missing file: {rel_name}")
            continue
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            errors.append(f"sha256 mismatch for {rel_name}: expected {expected_hex}, got {actual_hex}")
        checked += 1

    if sig_path.is_file():
        try:
            sig = json.loads(sig_path.read_text(encoding="utf-8"))
            actual_sums_sha = sha256_file(sums_path)
            if sig.get("bundle_sha256") != actual_sums_sha:
                errors.append(
                    f"bundle_sha256 mismatch: expected {sig.get('bundle_sha256')}, got {actual_sums_sha}"
                )
        except Exception as exc:
            errors.append(f"invalid bundle_signature.json: {exc}")

    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print(f"PASS: verified {checked} files in Boresight evidence bundle.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_engagement_bundle_html(
    eng: Dict[str, Any],
    *,
    receipt_check: Dict[str, Any],
    artifact_counts: Dict[str, int],
) -> str:
    esc = html.escape
    title = esc(str(eng.get("name") or eng.get("slug") or "Engagement"))
    slug = esc(str(eng.get("slug") or ""))
    status = esc(str(eng.get("status") or "active"))
    target = esc(str(eng.get("target") or "-"))
    program = esc(str(eng.get("program") or "-"))
    created = esc(str(eng.get("created_at") or "-"))
    updated = esc(str(eng.get("updated_at") or "-"))
    notes = esc(str(eng.get("notes") or ""))

    scope_val = eng.get("scope")
    if isinstance(scope_val, list):
        scope_str = ", ".join(esc(str(x)) for x in scope_val) or "-"
    elif scope_val:
        scope_str = esc(json.dumps(scope_val, ensure_ascii=False))
    else:
        scope_str = "-"

    # Build inline zero-CDN SVG bar chart for artifact breakdown
    kinds = sorted(artifact_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    max_cnt = max((v for _, v in kinds), default=1)
    bar_rows: List[str] = []
    svg_h = max(48, 24 + len(kinds) * 28)
    for idx, (k, cnt) in enumerate(kinds):
        y = 14 + idx * 28
        w = max(8, int(round(280.0 * cnt / max(1, max_cnt))))
        bar_rows.append(
            f'<text x="4" y="{y + 13}" font-family="monospace" font-size="12" fill="#1f2937">{esc(k.upper())}</text>'
            f'<rect x="110" y="{y}" width="{w}" height="18" rx="3" fill="#0f766e" />'
            f'<text x="{118 + w}" y="{y + 13}" font-family="monospace" font-size="12" fill="#111827">{cnt}</text>'
        )
    if not bar_rows:
        bar_rows.append(
            '<text x="8" y="28" font-family="monospace" font-size="12" fill="#6b7280">No pinned artifacts yet</text>'
        )
    svg_chart = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="460" height="{svg_h}" '
        f'viewBox="0 0 460 {svg_h}" role="img" aria-label="Pinned artifact breakdown">'
        + "".join(bar_rows)
        + "</svg>"
    )

    art_sections: List[str] = []
    for art in eng.get("artifacts") or []:
        a_kind = esc(str(art.get("kind") or "other").upper())
        a_title = esc(str(art.get("title") or ""))
        a_id = esc(str(art.get("id") or ""))
        a_ts = esc(str(art.get("created_at") or ""))
        a_sha = esc(str(art.get("content_sha256") or "")[:16])
        body_raw = art.get("content_md") or (
            json.dumps(art.get("payload"), indent=2, ensure_ascii=False)
            if art.get("payload") is not None
            else ""
        )
        body_esc = esc(str(body_raw)[:12000])
        art_sections.append(
            f"<section class='artifact'>"
            f"<h3><span class='badge'>{a_kind}</span> {a_title}</h3>"
            f"<div class='meta'>Artifact #{a_id} | {a_ts}"
            + (f" | sha256:{a_sha}..." if a_sha else "")
            + "</div>"
            + (f"<pre>{body_esc}</pre>" if body_esc else "")
            + "</section>"
        )
    if not art_sections:
        art_sections.append("<p class='muted'>No pinned artifacts recorded.</p>")

    chain_ok = bool(receipt_check.get("ok"))
    chain_lbl = "VERIFIED" if chain_ok else "BROKEN"
    chain_cls = "ok" if chain_ok else "fail"
    checked_n = int(receipt_check.get("checked") or 0)

    return (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:;\">\n"
        f"<title>Boresight Evidence Bundle - {title}</title>\n"
        "<style>\n"
        "body{font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1.25rem;color:#111827;background:#ffffff;line-height:1.5;}\n"
        "h1,h2,h3{color:#0f172a;}\n"
        "table{width:100%;border-collapse:collapse;margin:1rem 0;}\n"
        "th,td{border:1px solid #d1d5db;padding:0.45rem 0.65rem;text-align:left;font-size:0.92rem;}\n"
        "th{background:#f8fafc;width:22%;}\n"
        ".badge{display:inline-block;padding:0.12rem 0.45rem;border-radius:4px;background:#0f766e;color:#ffffff;font-family:monospace;font-size:0.78rem;}\n"
        ".ok{color:#15803d;font-weight:700;} .fail{color:#b91c1c;font-weight:700;}\n"
        ".artifact{border:1px solid #e5e7eb;border-radius:6px;padding:0.85rem 1rem;margin:0.85rem 0;page-break-inside:avoid;}\n"
        ".meta{color:#4b5563;font-size:0.82rem;font-family:monospace;margin-bottom:0.5rem;}\n"
        "pre{background:#f8fafc;border:1px solid #e2e8f0;padding:0.75rem;border-radius:4px;overflow-x:auto;white-space:pre-wrap;font-size:0.84rem;}\n"
        ".muted{color:#6b7280;font-style:italic;}\n"
        "@media print{body{margin:0.5rem;max-width:none;}}\n"
        "</style>\n</head>\n<body>\n"
        f"<h1>Boresight Offline Engagement Evidence Bundle: {title}</h1>\n"
        "<table>\n"
        f"<tr><th>Slug</th><td><code>{slug}</code></td><th>Status</th><td>{status}</td></tr>\n"
        f"<tr><th>Target</th><td>{target}</td><th>Program</th><td>{program}</td></tr>\n"
        f"<tr><th>Scope</th><td colspan='3'>{scope_str}</td></tr>\n"
        f"<tr><th>Created</th><td>{created}</td><th>Updated</th><td>{updated}</td></tr>\n"
        f"<tr><th>Receipt Chain</th><td colspan='3'><span class='{chain_cls}'>{chain_lbl}</span> ({checked_n} receipts verified)</td></tr>\n"
        "</table>\n"
        + (f"<h2>Operator Notes</h2><pre>{notes}</pre>\n" if notes else "")
        + f"<h2>Artifact Breakdown</h2>\n<div>{svg_chart}</div>\n"
        + f"<h2>Pinned Artifacts ({len(eng.get('artifacts') or [])})</h2>\n"
        + "\n".join(art_sections)
        + f"\n<footer><p class='meta'>Generated 100% offline by Boresight v{esc(__version__)}.</p></footer>\n"
        + "</body>\n</html>\n"
    )


def _render_engagement_bundle_md(
    eng: Dict[str, Any],
    *,
    receipt_check: Dict[str, Any],
    artifact_counts: Dict[str, int],
) -> str:
    lines = [
        f"# Executive Engagement Evidence Report: {eng.get('name') or eng['slug']}",
        "",
        f"- **Slug**: `{eng['slug']}`",
        f"- **Status**: {eng.get('status') or 'active'} | **Target**: {eng.get('target') or '-'} | **Program**: {eng.get('program') or '-'}",
        f"- **Created**: {eng.get('created_at') or '-'} | **Updated**: {eng.get('updated_at') or '-'}",
        f"- **Receipt Chain**: {'VERIFIED' if receipt_check.get('ok') else 'BROKEN'} ({receipt_check.get('checked', 0)} checked)",
    ]
    scope = eng.get("scope")
    if scope:
        if isinstance(scope, list):
            lines.append(f"- **Scope**: {', '.join(str(x) for x in scope)}")
        else:
            lines.append(f"- **Scope**: `{json.dumps(scope, ensure_ascii=False)}`")
    if artifact_counts:
        summary_parts = ", ".join(f"{k}={v}" for k, v in sorted(artifact_counts.items()))
        lines.append(f"- **Artifacts by Kind**: {summary_parts}")
    if eng.get("notes"):
        lines.extend(["", "## Operator Notes", str(eng["notes"])])
    arts = eng.get("artifacts") or []
    lines.append(f"\n## Pinned Artifacts ({len(arts)})")
    if not arts:
        lines.append("_No pinned artifacts yet._")
    for a in arts:
        lines.append(f"\n### [{str(a.get('kind') or 'other').upper()}] {a.get('title') or ''} (id={a.get('id')}, {a.get('created_at') or ''})")
        if a.get("ref_id"):
            lines.append(f"- Reference: `{a['ref_id']}`")
        if a.get("content_sha256"):
            lines.append(f"- SHA-256: `{a['content_sha256']}`")
        if a.get("content_md"):
            lines.append("\n" + str(a["content_md"]).strip())
        elif a.get("payload") is not None:
            lines.append("\n```json\n" + json.dumps(a["payload"], indent=2, ensure_ascii=False) + "\n```")
    return "\n".join(lines).strip() + "\n"


def _build_engagement_sarif(eng: Dict[str, Any]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    sev_to_level = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
        "none": "note",
    }
    for art in eng.get("artifacts") or []:
        kind = str(art.get("kind") or "other").lower()
        payload = art.get("payload") if isinstance(art.get("payload"), dict) else {}
        sev = str(payload.get("predicted_severity") or payload.get("severity") or "medium").lower()
        rule_id = str(payload.get("predicted_class") or f"boresight-{kind}")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"Boresight engagement artifact ({kind})"},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(sev, "warning"),
                "message": {"text": str(art.get("title") or rule_id)},
                "properties": {
                    "artifact_id": art.get("id"),
                    "kind": kind,
                    "ref_id": art.get("ref_id"),
                    "content_sha256": art.get("content_sha256"),
                    "created_at": art.get("created_at"),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Boresight",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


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
        readonly: Optional[bool] = None,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.settings = settings or BoresightSettings.from_env(
            db_path=db_path, state_db_path=state_db_path, embedder_dir=embedder_dir
        )
        eff_readonly = bool(self.settings.readonly) if readonly is None else bool(readonly)
        self.readonly: bool = eff_readonly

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
            readonly=eff_readonly,
            state_db_path=self.state_db_path,
            settings=self.settings,
        )
        self.search_engine = HybridSearchEngine(
            self.db, embedder_dir=self.settings.embedder_dir, settings=self.settings
        )
        self.subdomains = SubdomainStore(self.db)
        self.tools = ToolRuntime(self.db, self.search_engine, self.subdomains)
        self._llm: Optional[Any] = None
        self._llm_lock = threading.Lock()

    def _state_is_readonly(self) -> bool:
        if getattr(self.db, "has_state_db", False):
            return bool(getattr(self.db, "state_readonly", False))
        return bool(self.db.readonly)

    def _get_llm(self) -> Any:
        """Lazily create and cache `AsmieRuntime` for multi-turn `ask()` / `triage()` reuse."""
        if self._llm is not None:
            return self._llm
        with self._llm_lock:
            if self._llm is None:
                from .engine.asmie_runtime import AsmieRuntime

                self._llm = AsmieRuntime(self.settings)
            return self._llm

    def close(self) -> None:
        """Release cached LLM runtime, shut down `bs-search` worker pool, then close SQLite handles."""
        llm_to_close: Optional[Any] = None
        with self._llm_lock:
            llm_to_close = self._llm
            self._llm = None
        try:
            if llm_to_close is not None:
                llm_to_close.close()
        finally:
            try:
                se = getattr(self, "search_engine", None)
                pool = getattr(se, "_search_pool", None) if se is not None else None
                if se is not None and hasattr(se, "close"):
                    se.close()
                if pool is not None:
                    try:
                        pool.shutdown(wait=True)
                    except Exception:
                        pass
            finally:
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

    def profile_target(
        self,
        target: str,
        *,
        technologies: Optional[Sequence[str]] = None,
        ports: Optional[Sequence[Any]] = None,
        cwes: Optional[Sequence[str]] = None,
        subdomains: Optional[Sequence[str]] = None,
        program: Optional[str] = None,
        limit: int = 6,
    ) -> Dict[str, Any]:
        """Build an empirical offline defensive risk profile (H1 / CWE / KEV / EPSS / OWASP / SigmaHQ)."""
        args: Dict[str, Any] = {"target": target, "limit": limit}
        if technologies:
            args["technologies"] = list(technologies)
        if ports:
            args["ports"] = list(ports)
        if cwes:
            args["cwes"] = list(cwes)
        if subdomains:
            args["subdomains"] = list(subdomains)
        if program:
            args["program"] = program
        return self.tools.execute("boresight_profile_target", args, caller="sdk", record_audit=False)["data"]

    def correlate_attack_chain(
        self,
        seed: str,
        *,
        vuln_class: Optional[str] = None,
        limit: int = 6,
    ) -> Dict[str, Any]:
        """Correlate a CVE/CWE/finding seed into empirical multi-step attack chains & kill-chain breaks offline."""
        args: Dict[str, Any] = {"seed": seed, "limit": limit}
        if vuln_class:
            args["vuln_class"] = vuln_class
        return self.tools.execute("boresight_correlate_attack_chain", args, caller="sdk", record_audit=False)["data"]

    def sync_status(self) -> Dict[str, Any]:
        """Return offline corpus, delta overlay, and Receipt Ledger status."""
        return self.tools.execute("boresight_sync_status", {}, caller="sdk", record_audit=False)["data"]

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
        include_review: bool = False,
        limit: int = 3,
    ) -> EnrichFindingsResult:
        """Parse and enrich Nuclei, Burp, SARIF 2.1.0, Nmap, SBOM, Trivy, Semgrep, Checkov, Checksec, Shearwall, Bulkhead, Caplock, eBPF-Sentinel, or Metamorph offline."""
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
                include_review=include_review,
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
        cvss_vector: Optional[str] = None,
        cvss_score: Optional[float] = None,
        template: str = "h1",
        engagement: Optional[str] = None,
        use_llm: bool = True,
        max_tokens: int = 512,
    ) -> TriageResult:
        """Pre-submission finding triage delegated strictly to `engine.agent.run_triage` with cached LLM."""
        tpl = (template or "h1").strip().lower()
        if tpl not in VALID_TRIAGE_TEMPLATES:
            raise ValueError(
                f"Invalid triage template {template!r}. Expected one of: {', '.join(VALID_TRIAGE_TEMPLATES)}."
            )

        clean_vec = (cvss_vector or "").strip() or None
        eff_cvss_score: Optional[float] = float(cvss_score) if cvss_score is not None else None
        if clean_vec is not None and eff_cvss_score is None:
            computed = compute_cvss_base_score(clean_vec)
            if computed is None:
                raise ValueError(f"Invalid CVSS v3.x vector string: {clean_vec!r}")
            eff_cvss_score = computed

        eff_sev_claim = severity_claim
        if not eff_sev_claim and eff_cvss_score is not None:
            band = _cvss_severity_band(eff_cvss_score)
            if band in ("none", "low", "medium", "high", "critical"):
                eff_sev_claim = band

        from .engine import agent as agent_mod

        llm = self._get_llm() if use_llm else None
        out = _run_coro_sync(
            _call_supported(
                agent_mod.run_triage,
                self.tools,
                llm,
                title=title,
                description=description,
                program=program,
                weakness=weakness,
                severity_claim=eff_sev_claim,
                cvss_vector=clean_vec,
                cvss_score=eff_cvss_score,
                template=tpl,
                engagement=engagement,
                max_tokens=max_tokens,
            )
        )
        out = dict(out)
        out.setdefault("template", tpl)
        out.setdefault("mode", "llm" if (llm is not None and getattr(llm, "available", False)) else "deterministic")
        if clean_vec is not None and not out.get("cvss_vector"):
            out["cvss_vector"] = clean_vec
        if eff_cvss_score is not None and out.get("cvss_score") is None:
            out["cvss_score"] = round(eff_cvss_score, 1)
        if (
            (out.get("cvss_vector") or out.get("cvss_score") is not None)
            and isinstance(out.get("finding_draft_md"), str)
            and "CVSS" not in out["finding_draft_md"]
        ):
            cvss_str = (
                f"{out['cvss_score']:.1f} (`{out['cvss_vector']}`)"
                if (out.get("cvss_score") is not None and out.get("cvss_vector"))
                else (f"{out['cvss_score']:.1f}" if out.get("cvss_score") is not None else f"`{out['cvss_vector']}`")
            )
            out["finding_draft_md"] = (
                out["finding_draft_md"].rstrip() + f"\n\n**CVSS v3.x**: {cvss_str}\n"
            )
        return out  # type: ignore[return-value]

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
        """Ask the local ASMIE analyst a grounded security question using the cached LLM runtime."""
        from .engine.agent import run_ask_sync_payload

        llm = self._get_llm()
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

    # -----------------------------------------------------------------------
    # Sessions & Receipts Helpers
    # -----------------------------------------------------------------------

    def list_sessions(self, *, limit: int = 30, offset: int = 0) -> Dict[str, Any]:
        """List persisted local agent sessions with message and receipt counts."""
        from .engine import agent as agent_mod

        try:
            return agent_mod.list_sessions(self.db, limit=limit, offset=offset)
        except sqlite3.OperationalError:
            return {"total": 0, "sessions": []}

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Fetch full turns, tool receipts, and chain verification for a session."""
        from .engine import agent as agent_mod

        try:
            return agent_mod.get_session_detail(self.db, session_id)
        except sqlite3.OperationalError:
            return None

    def delete_session(self, session_id: str) -> bool:
        """Delete an agent session and its messages from the state database."""
        if self._state_is_readonly():
            raise PermissionError("BoresightKB is opened in read-only mode; cannot delete sessions.")
        from .engine import agent as agent_mod

        return bool(agent_mod.delete_session(self.db, session_id))

    def list_receipts(
        self,
        *,
        session_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        caller: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """List cryptographic tool execution receipts with optional filters."""
        from .engine import receipts as rcpt_mod

        try:
            return rcpt_mod.list_receipts(
                self.db,
                session_id=session_id,
                tool_name=tool_name,
                caller=caller,
                limit=limit,
                offset=offset,
            )
        except sqlite3.OperationalError:
            return {"total": 0, "receipts": [], "chain_verification": None}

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
        if self._state_is_readonly():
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
        if self._state_is_readonly():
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
        if self._state_is_readonly():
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

    def update_engagement(
        self,
        slug: str,
        *,
        name: Optional[str] = None,
        target: Optional[str] = None,
        program: Optional[str] = None,
        scope: Any = None,
        status: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> Optional[EngagementRecord]:
        """Partially update an engagement's metadata; returns None if not found."""
        if self._state_is_readonly():
            raise PermissionError("BoresightKB is opened in read-only mode; cannot update engagements.")
        upd_fn = getattr(self.db, "update_engagement", None)
        if callable(upd_fn):
            raw = _call_supported(
                upd_fn,
                slug,
                name=name,
                target=target,
                program=program,
                scope=scope,
                status=status,
                notes=notes,
            )
            return _shape_engagement(raw) if isinstance(raw, dict) else None
        existing = self.get_engagement(slug)
        if existing is None:
            return None
        return self.create_engagement(
            slug=slug,
            name=name if name is not None else str(existing.get("name") or slug),
            target=target if target is not None else existing.get("target"),
            program=program if program is not None else existing.get("program"),
            scope=scope if scope is not None else existing.get("scope"),
            status=status if status is not None else str(existing.get("status") or "active"),
            notes=notes if notes is not None else existing.get("notes"),
        )

    def delete_engagement_artifact(self, slug: str, artifact_id: int) -> bool:
        """Delete a single pinned artifact from an engagement."""
        if self._state_is_readonly():
            raise PermissionError("BoresightKB is opened in read-only mode; cannot delete engagement artifacts.")
        del_fn = getattr(self.db, "delete_engagement_artifact", None)
        if callable(del_fn):
            return bool(del_fn(slug, int(artifact_id)))
        try:
            with _state_write_ctx(self.db) as conn:
                cur = conn.execute(
                    "DELETE FROM engagement_artifacts WHERE engagement_slug = ? AND id = ?",
                    (slug, int(artifact_id)),
                )
                if cur.rowcount > 0:
                    conn.execute("UPDATE engagements SET updated_at = ? WHERE slug = ?", (_now_iso(), slug))
                    return True
                return False
        except sqlite3.OperationalError:
            return False

    def delete_engagement(self, slug: str) -> bool:
        """Delete an engagement and cascade-delete its pinned artifacts."""
        if self._state_is_readonly():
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

    def export_engagement_bundle(
        self,
        slug: str,
        out_path: Optional[str | Path] = None,
    ) -> Dict[str, Any]:
        """Export an engagement as a signed, 100% offline, zero-CDN `.zip` evidence bundle.

        Contains:
          - `executive_report.md`
          - `executive_report.html` (print-styled, inline SVG chart, zero CDN/external assets)
          - `engagement.json`
          - `findings.sarif.json`
          - `receipts.json`
          - `verify_bundle.py` (standalone zero-dependency integrity verifier)
          - `SHA256SUMS`
          - `bundle_signature.json` (SHA-256 + optional HMAC-SHA256 using local receipt key)
        """
        eng = self.get_engagement(slug)
        if eng is None:
            raise KeyError(f"Engagement not found: {slug}")

        receipt_check = dict(self.verify_receipts())
        receipts_data = self.list_receipts(limit=200)
        artifact_counts: Dict[str, int] = {}
        for art in eng.get("artifacts") or []:
            k = str(art.get("kind") or "other").lower()
            artifact_counts[k] = artifact_counts.get(k, 0) + 1

        now_iso = _now_iso()
        md_text = _render_engagement_bundle_md(
            dict(eng), receipt_check=receipt_check, artifact_counts=artifact_counts
        )
        html_text = _render_engagement_bundle_html(
            dict(eng), receipt_check=receipt_check, artifact_counts=artifact_counts
        )
        sarif_obj = _build_engagement_sarif(dict(eng))
        eng_json = json.dumps(
            {
                "schema": "boresight-engagement-bundle-v1",
                "generated_at": now_iso,
                "engine": f"boresight/{__version__}",
                "offline": True,
                "engagement": eng,
                "artifact_counts": artifact_counts,
            },
            indent=2,
            ensure_ascii=False,
            default=str,
        ) + "\n"
        receipts_json = json.dumps(
            {
                "generated_at": now_iso,
                "chain_verification": receipt_check,
                "total": receipts_data.get("total", 0),
                "receipts": receipts_data.get("receipts", []),
            },
            indent=2,
            ensure_ascii=False,
            default=str,
        ) + "\n"
        sarif_json = json.dumps(sarif_obj, indent=2, ensure_ascii=False) + "\n"
        verifier_py = _render_bundle_verify_script()

        content_files: Dict[str, bytes] = {
            "engagement.json": eng_json.encode("utf-8"),
            "executive_report.md": md_text.encode("utf-8"),
            "executive_report.html": html_text.encode("utf-8"),
            "findings.sarif.json": sarif_json.encode("utf-8"),
            "receipts.json": receipts_json.encode("utf-8"),
            "verify_bundle.py": verifier_py.encode("utf-8"),
        }

        sha_lines: List[str] = []
        file_digests: Dict[str, str] = {}
        for fname in sorted(content_files.keys()):
            digest = hashlib.sha256(content_files[fname]).hexdigest()
            file_digests[fname] = digest
            sha_lines.append(f"{digest}  {fname}")
        sha_sums_bytes = ("\n".join(sha_lines) + "\n").encode("utf-8")
        bundle_sha256 = hashlib.sha256(sha_sums_bytes).hexdigest()

        # Sign bundle_sha256 using existing receipt key if present (strictly read-only lookup!)
        signed = False
        sig_key_id: Optional[str] = None
        sig_hmac: Optional[str] = None
        try:
            from .engine import receipts as rcpt_mod

            kp = rcpt_mod._key_path_for(self.db)
            active_kid, keys = rcpt_mod.load_keyring(kp, readonly=True, create_if_missing=False)
            if active_kid and active_kid in keys:
                sig_payload = f"boresight-bundle-v1|{eng['slug']}|{bundle_sha256}".encode("utf-8")
                sig_hmac = rcpt_mod.hmac_sha256_hex(keys[active_kid], sig_payload, self.settings)
                sig_key_id = active_kid
                signed = True
        except Exception:
            signed = False

        sig_doc = {
            "schema": "boresight-engagement-bundle-signature-v1",
            "slug": eng["slug"],
            "generated_at": now_iso,
            "engine": f"boresight/{__version__}",
            "bundle_sha256": bundle_sha256,
            "file_count": len(content_files),
            "signed": signed,
            "hmac_alg": "hmac-sha256" if signed else None,
            "key_id": sig_key_id,
            "hmac_sha256": sig_hmac,
        }
        sig_bytes = (json.dumps(sig_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

        buf = io.BytesIO()
        fixed_dt = (2026, 1, 1, 0, 0, 0)
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            all_entries = {
                **content_files,
                "SHA256SUMS": sha_sums_bytes,
                "bundle_signature.json": sig_bytes,
            }
            for fname in sorted(all_entries.keys()):
                zi = zipfile.ZipInfo(fname, date_time=fixed_dt)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = (0o100755 if fname == "verify_bundle.py" else 0o100644) << 16
                zf.writestr(zi, all_entries[fname])

        zip_bytes = buf.getvalue()
        resolved_out: Optional[str] = None
        if out_path is not None:
            dest = Path(out_path).expanduser().resolve()
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
            try:
                with os.fdopen(tmp_fd, "wb") as fh:
                    fh.write(zip_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, dest)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            resolved_out = str(dest)

        res: Dict[str, Any] = {
            "ok": True,
            "slug": eng["slug"],
            "path": resolved_out,
            "bytes": len(zip_bytes),
            "file_count": len(content_files) + 2,
            "files": sorted([*content_files.keys(), "SHA256SUMS", "bundle_signature.json"]),
            "bundle_sha256": bundle_sha256,
            "signed": signed,
            "key_id": sig_key_id,
            "hmac_sha256": sig_hmac,
            "receipt_chain_valid": bool(receipt_check.get("ok")),
        }
        if out_path is None:
            res["zip_bytes"] = zip_bytes
        return res

    def _compute_empirical_cvss_for_export(
        self,
        *,
        report_ids: Sequence[int],
        cve_scores: Sequence[float],
    ) -> Dict[str, Any]:
        scores: List[float] = [float(s) for s in cve_scores if s is not None and 0.0 < float(s) <= 10.0]
        source_parts: List[str] = []
        if scores:
            source_parts.append("matched_cves")
        rep_scores: List[float] = []
        for rid in report_ids:
            try:
                rep = self.get_report(int(rid), max_chars=256)
            except Exception:
                rep = None
            if rep and rep.get("cvss") is not None:
                val = float(rep["cvss"])
                if 0.0 < val <= 10.0:
                    rep_scores.append(val)
        if rep_scores:
            scores.extend(rep_scores)
            source_parts.append("h1_precedents")
        if not scores:
            return {
                "median_score": None,
                "max_score": None,
                "sample_size": 0,
                "severity_band": "unscored",
                "source": "corpus_no_cvss_recorded",
            }
        scores.sort()
        median = round(scores[len(scores) // 2], 1)
        mx = round(scores[-1], 1)
        return {
            "median_score": median,
            "max_score": mx,
            "sample_size": len(scores),
            "severity_band": _cvss_severity_band(median),
            "source": "+".join(source_parts) or "corpus",
        }

    def export_ecosystem(
        self,
        target: str,
        *,
        program: str = "Shopify",
        scenario: Optional[str] = None,
        vuln_class: str = "SSRF",
        protection: str = "ssrf",
        technologies: Optional[Sequence[str]] = None,
        limit: int = 5,
        validate_schema: bool = True,
    ) -> Dict[str, Any]:
        """Export schema-validated offline bundles for all six `xonoxitron` ecosystem targets."""
        tgt = normalize_target(target)

        # Delegate strictly to canonical `boresight.core.ecosystem.export_ecosystem` when available
        eff_program = (program or "Shopify").strip() or "Shopify"
        eff_class = (vuln_class or "SSRF").strip() or "SSRF"
        eff_scenario = (
            scenario.strip()
            if scenario and scenario.strip()
            else f"{eff_class} affecting {eff_program} application boundary"
        )
        eff_techs = [str(t).strip() for t in (technologies or ()) if str(t).strip()]
        lim = min(max(int(limit or 5), 1), 25)

        try:
            from .core import ecosystem as eco_mod  # type: ignore[attr-defined]

            fn = getattr(eco_mod, "export_ecosystem", None)
            if callable(fn):
                eco_res = dict(
                    _call_supported(
                        fn,
                        self,
                        tgt,
                        program=eff_program,
                        scenario=eff_scenario,
                        vuln_class=eff_class,
                        protection=protection,
                        technologies=eff_techs,
                        limit=lim,
                        validate=validate_schema,
                    )
                )
                payload_obj = eco_res["payload"]
                if tgt == "ebpf-sentinel":
                    out_fmt = "yaml"
                    rendered_str = str(
                        eco_res.get("yaml")
                        or (json.dumps(payload_obj, indent=2, ensure_ascii=False) + "\n")
                    )
                else:
                    out_fmt = "json"
                    rendered_str = json.dumps(payload_obj, indent=2, ensure_ascii=False) + "\n"
                eco_res["ok"] = True
                eco_res["schema_validated"] = bool(eco_res.get("validated", validate_schema))
                eco_res["format"] = out_fmt
                eco_res["rendered"] = rendered_str
                return eco_res
        except ImportError:
            pass

        now_z = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        schema_file = ""
        payload: Dict[str, Any]
        rendered: str
        out_format: str

        if tgt == "metamorph":
            schema_file = "metamorph.prior-art.v1.json"
            hunt = self.hunt_target(
                eff_program,
                focus=f"{eff_class} {eff_scenario}"[:180],
                technologies=eff_techs or None,
                limit=lim,
            )
            h1_hits = self.hybrid_search(
                eff_scenario, scope="reports", mode="hybrid", alpha=0.55, limit=lim
            )["results"]
            bypasses = self.find_bypasses(
                protection=protection, blocked_by=eff_scenario, limit=lim, excerpt_chars=260
            )
            playbook = self.get_testing_playbook(eff_class, limit=2, excerpt_chars=240)
            cve_audit = self.find_cves(eff_techs, limit=lim) if eff_techs else {"results": []}

            kev_variants: List[Dict[str, Any]] = []
            for grp in cve_audit.get("results") or []:
                for c in grp.get("cves") or []:
                    cid = str(c.get("id") or "").upper()
                    if not re.match(r"^CVE-\d{4}-\d{4,7}$", cid):
                        continue
                    kev_variants.append(
                        {
                            "technology": str(grp.get("technology") or ""),
                            "cve_id": cid,
                            "name": c.get("name"),
                            "severity": c.get("severity"),
                            "cvss": c.get("cvss"),
                            "kev": bool(c.get("exploited_in_the_wild")),
                            "epss_percent": c.get("exploit_likelihood_percent"),
                            "version_fit": c.get("version_fit"),
                            "has_check": bool(c.get("run")),
                        }
                    )

            lateral_refs: Dict[str, List[Dict[str, Any]]] = {}
            for src in ("HackTricks", "PayloadsAllTheThings", "Exploit-DB"):
                hits = self.hybrid_search(
                    eff_scenario, scope="techniques", source=src, mode="hybrid", limit=2
                )["results"]
                lateral_refs[src] = [
                    {
                        "id": h["id"],
                        "title": str(h.get("title") or ""),
                        "rrf_score": round(float(h.get("rrf_score") or 0.0), 4),
                        "url": h.get("url"),
                    }
                    for h in hits
                ]

            hunt_sum = hunt.get("summary") or {}
            quartiles = hunt.get("payout_quartiles") or {}
            payload = {
                "schema": "xonoxitron.metamorph.prior-art.v1",
                "source_engine": f"boresight/{__version__}",
                "offline": True,
                "generated_at": now_z,
                "target": eff_program,
                "scenario": eff_scenario,
                "vuln_class": eff_class,
                "hunt_summary": {
                    "total_reports": int(hunt_sum.get("total_reports") or 0),
                    "total_cves": int(hunt_sum.get("total_cves") or 0),
                    "kev_count": int(hunt_sum.get("kev_count") or 0),
                    "payout_median_usd": int(quartiles.get("median") or 0),
                },
                "prior_art_reports": [
                    {
                        "report_id": int(r["id"]),
                        "program": r.get("program"),
                        "severity": r.get("severity"),
                        "bounty_usd": r.get("bounty_usd"),
                        "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                        "title": str(r.get("title") or ""),
                    }
                    for r in h1_hits
                ],
                "kev_and_cve_variants": kev_variants,
                "defense_bypass_precedents": [
                    {
                        "report_id": int(b["id"]),
                        "program": b.get("program"),
                        "got_past": list(b.get("got_past") or []),
                        "title": str(b.get("title") or ""),
                    }
                    for b in (bypasses.get("results") or [])
                ],
                "often_chained_with": list((playbook.get("often_chained_with") or [])[:5]),
                "lateral_references": lateral_refs,
            }
            out_format = "json"
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

        elif tgt == "bounty-report-studio":
            schema_file = "bounty-report-studio.draft.v1.json"
            hunt = self.hunt_target(
                eff_program,
                focus=f"{eff_class} {eff_scenario}"[:180],
                technologies=eff_techs or None,
                limit=lim,
            )
            h1_hits = self.hybrid_search(
                eff_scenario, scope="reports", mode="hybrid", alpha=0.55, limit=lim
            )["results"]
            prog_hist = hunt.get("program_history") or {}
            if not prog_hist:
                try:
                    prog_hist = self.get_program_history(eff_program, limit=5)
                except Exception:
                    prog_hist = {}
            cwe_hits = self.hybrid_search(
                f"{eff_class} {eff_scenario}", scope="techniques", source="MITRE-CWE", limit=2
            )["results"]
            owasp_fix = self.hybrid_search(
                f"{eff_class} prevention remediation allowlist",
                scope="techniques",
                source="OWASP-CheatSheets",
                limit=2,
            )["results"]
            wstg_qa = self.hybrid_search(
                f"testing for {eff_class} {eff_scenario}",
                scope="techniques",
                source="OWASP-WSTG",
                limit=2,
            )["results"]

            bounties = sorted(int(round(float(r["bounty_usd"]))) for r in h1_hits if r.get("bounty_usd"))
            quartiles = hunt.get("payout_quartiles") or {}
            median_bounty = (
                bounties[len(bounties) // 2]
                if bounties
                else (int(quartiles["median"]) if quartiles.get("median") else None)
            )
            max_bounty = (
                bounties[-1]
                if bounties
                else (int(quartiles["max"]) if quartiles.get("max") else None)
            )
            p25_bounty = (
                int(quartiles["p25"])
                if quartiles.get("p25")
                else (bounties[len(bounties) // 4] if bounties else None)
            )
            p75_bounty = (
                int(quartiles["p75"])
                if quartiles.get("p75")
                else (bounties[(3 * len(bounties)) // 4] if bounties else None)
            )

            cwe_label = str(cwe_hits[0]["title"]) if cwe_hits else eff_class
            cwe_codes = _CWE_ID_RE.findall(cwe_label)
            cwe_code = cwe_codes[0].upper() if cwe_codes else "CWE-918"

            cve_scores: List[float] = []
            for c_item in hunt.get("stack_cves") or []:
                if isinstance(c_item, dict) and c_item.get("cvss") is not None:
                    cve_scores.append(float(c_item["cvss"]))
            empirical_cvss = self._compute_empirical_cvss_for_export(
                report_ids=[int(r["id"]) for r in h1_hits],
                cve_scores=cve_scores,
            )

            prog_name = str(prog_hist.get("program") or eff_program)
            prog_total = int(prog_hist.get("total_reports") or 0)
            prog_bounties = float(prog_hist.get("bounties_usd") or 0.0)

            prior_art = [
                {
                    "report_id": int(r["id"]),
                    "program": r.get("program"),
                    "severity": r.get("severity"),
                    "bounty_usd": r.get("bounty_usd"),
                    "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                    "title": str(r.get("title") or ""),
                }
                for r in h1_hits
            ]
            owasp_out = [
                {
                    "title": str(it.get("title") or ""),
                    "url": it.get("url"),
                    "snippet": _clip_line(str(it.get("snippet") or ""), 200),
                }
                for it in owasp_fix
            ]
            wstg_out = [
                {
                    "title": str(it.get("title") or ""),
                    "snippet": _clip_line(str(it.get("snippet") or ""), 180),
                }
                for it in wstg_qa
            ]

            cvss_display = (
                f"Empirical Median `{empirical_cvss['median_score']:.1f}` ({empirical_cvss['severity_band'].upper()}, "
                f"max `{empirical_cvss['max_score']:.1f}`, n={empirical_cvss['sample_size']})"
                if empirical_cvss["median_score"] is not None
                else "Unscored in matched precedents"
            )
            md_lines = [
                f"# [DRAFT] {eff_scenario}",
                "",
                "| Field | Pre-Filled Empirical Value |",
                "| :--- | :--- |",
                f"| **Target Program** | `{prog_name}` ({prog_total} disclosed reports, `${int(prog_bounties):,}` historic total) |",
                f"| **Vulnerability Class** | `{eff_class}` |",
                f"| **Primary CWE** | `{cwe_code}` ({cwe_label}) |",
                f"| **Empirical Corpus CVSS** | {cvss_display} |",
                f"| **Empirical Precedent Payout** | Median: `{f'${median_bounty:,}' if median_bounty else 'n/a'}` / Max: `{f'${max_bounty:,}' if max_bounty else 'n/a'}` |",
                "",
                "## Summary",
                f"{eff_scenario}. Confirm in-scope asset and attach deterministic request/response evidence.",
                "",
                "## Prior-Art Collision Radar",
                *[
                    f"- **#{p['report_id']}** [{p.get('program') or 'unknown'} | {p.get('severity') or 'n/a'}] {p['title']}"
                    for p in prior_art
                ],
                "",
                "## Recommended Remediation (OWASP)",
                *[f"- **{o['title']}**: {o['snippet']}" for o in owasp_out],
                "",
                "## Verification Plan (OWASP WSTG)",
                *[f"- **{w['title']}**: {w['snippet']}" for w in wstg_out],
            ]
            md_text = "\n".join(md_lines).strip() + "\n"

            payload = {
                "schema": "xonoxitron.bounty-report-studio.draft.v1",
                "source_engine": f"boresight/{__version__}",
                "offline": True,
                "generated_at": now_z,
                "program": {
                    "name": prog_name,
                    "total_reports": prog_total,
                    "bounties_usd": round(prog_bounties, 2),
                },
                "title": eff_scenario,
                "vuln_class": eff_class,
                "cwe_id": cwe_code,
                "cwe_label": cwe_label,
                "empirical_cvss": empirical_cvss,
                "empirical_payout_usd": {
                    "p25": p25_bounty,
                    "median": median_bounty,
                    "p75": p75_bounty,
                    "max": max_bounty,
                },
                "prior_art_radar": prior_art,
                "owasp_remediation": owasp_out,
                "wstg_verification": wstg_out,
                "markdown": md_text,
            }
            out_format = "json"
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

        else:
            # ebpf-sentinel
            schema_file = "ebpf-sentinel.detection-bundle.v1.json"
            attack_hits = self.hybrid_search(
                f"{eff_scenario} cloud metadata credential access",
                scope="techniques",
                source="MITRE-ATTACK",
                limit=lim,
            )["results"]
            sigma_hits = self.hybrid_search(
                f"{eff_class} {eff_scenario} web request alert",
                scope="techniques",
                source="SigmaHQ",
                limit=lim,
            )["results"]
            gtfo_hits = self.hybrid_search(
                "reverse shell network outbound file read",
                scope="techniques",
                source="GTFOBins",
                limit=2,
            )["results"]

            tids: List[str] = []
            attack_out: List[Dict[str, Any]] = []
            for item in attack_hits:
                found = _ATTACK_TID_RE.findall(str(item.get("title") or ""))
                tid = found[0] if found else "UNMAPPED"
                if tid != "UNMAPPED" and tid not in tids:
                    tids.append(tid)
                entry: Dict[str, Any] = {
                    "technique_id": tid,
                    "title": str(item.get("title") or ""),
                    "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
                }
                if item.get("url"):
                    entry["reference"] = str(item["url"])
                attack_out.append(entry)

            sigma_out: List[Dict[str, Any]] = []
            for item in sigma_hits:
                entry = {
                    "boresight_tech_id": item["id"],
                    "title": str(item.get("title") or ""),
                    "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
                }
                if item.get("url"):
                    entry["reference"] = str(item["url"])
                sigma_out.append(entry)

            gtfo_out = [
                {"boresight_tech_id": item["id"], "title": str(item.get("title") or "")}
                for item in gtfo_hits
            ]

            payload = {
                "schema": "xonoxitron.ebpf-sentinel.detection-bundle.v1",
                "generated_by": f"boresight/{__version__}",
                "offline": True,
                "generated_at": now_z,
                "scenario": eff_scenario,
                "vuln_class": eff_class,
                "kernel_sensors": [
                    {
                        "hook": "tracepoint/syscalls/sys_enter_connect",
                        "watch": "outbound_metadata_and_rfc1918_egress",
                        "description": "Alert when web application workers initiate unexpected egress sockets to link-local metadata ranges.",
                    },
                    {
                        "hook": "tracepoint/sched/sched_process_exec",
                        "watch": "unexpected_child_process_from_web_worker",
                        "description": "Alert when HTTP/PDF/worker processes spawn interactive interpreters or network utilities.",
                    },
                ],
                "mitre_attack_techniques": attack_out,
                "sigmahq_rules": sigma_out,
                "gtfobins_exec_watch": gtfo_out,
                "attack_ids_summary": tids,
            }
            out_format = "yaml"
            try:
                import yaml

                rendered = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
            except ImportError:
                rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

        schema_validated = False
        if validate_schema and schema_file:
            schema_path = self.settings.root_dir / "docs" / "schemas" / schema_file
            if schema_path.is_file():
                schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
                _validate_json_schema_basic(payload, schema_doc)
                schema_validated = True

        return {
            "ok": True,
            "target": tgt,
            "schema": payload["schema"],
            "schema_validated": schema_validated,
            "format": out_format,
            "payload": payload,
            "rendered": rendered,
        }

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
        readonly: Optional[bool] = None,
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
        self._open_lock: Optional[asyncio.Lock] = None
        self._open_lock_loop: Optional[asyncio.AbstractEventLoop] = None
        self._sync_init_lock = threading.Lock()

    def _get_open_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._open_lock is None or self._open_lock_loop is not loop:
            self._open_lock = asyncio.Lock()
            self._open_lock_loop = loop
        return self._open_lock

    def _ensure_kb(self) -> BoresightKB:
        if self._kb is None:
            with self._sync_init_lock:
                if self._kb is None:
                    self._kb = BoresightKB(**self._init_kwargs)
        return self._kb

    async def _get_kb(self) -> BoresightKB:
        """Race-free, event-loop-safe lazy initialization guarded by `asyncio.Lock` inside `to_thread`."""
        if self._kb is not None:
            return self._kb
        lock = self._get_open_lock()
        async with lock:
            if self._kb is None:
                self._kb = await asyncio.to_thread(lambda: BoresightKB(**self._init_kwargs))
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
        await self._get_kb()
        return self

    async def close(self) -> None:
        lock = self._get_open_lock()
        async with lock:
            if self._kb is not None:
                kb = self._kb
                self._kb = None
                await asyncio.to_thread(kb.close)

    async def __aenter__(self) -> "AsyncBoresightKB":
        return await self.open()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def _run(self, method_name: str, *args: Any, **kwargs: Any) -> Any:
        kb = await self._get_kb()
        fn = getattr(kb, method_name)
        return await asyncio.to_thread(lambda: fn(*args, **kwargs))

    async def ask_stream(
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
        cancel_event: Optional[threading.Event] = None,
    ) -> AsyncIterator[Dict[str, Any]]:
        """Stream grounded ASMIE analyst events (`context`, `token`, `done`, `error`)."""
        from .engine.agent import run_ask_stream

        kb = await self._get_kb()
        llm = await asyncio.to_thread(kb._get_llm)
        async for ev in run_ask_stream(
            kb.tools,
            llm,
            question=question,
            program=program,
            topic=topic,
            scope=scope,
            mode=mode,
            limit=limit,
            max_tokens=max_tokens,
            temperature=temperature,
            cancel_event=cancel_event,
        ):
            yield ev

    async def agent_stream(
        self,
        prompt: str,
        *,
        session_id: Optional[str] = None,
        mode: str = "agent",
        program: Optional[str] = None,
        engagement: Optional[str] = None,
        allow_private_docs: bool = False,
        max_steps: int = 3,
        max_tokens: int = 640,
        temperature: float = 0.15,
        cancel_event: Optional[threading.Event] = None,
    ) -> AsyncIterator[Dict[str, Any]]:
        """Stream multi-step local ReAct agent events (`session`, `status`, `tool_call`, `tool_result`, `token`, `done`)."""
        from .engine.agent import run_agent_stream

        kb = await self._get_kb()
        llm = await asyncio.to_thread(kb._get_llm)
        async for ev in run_agent_stream(
            kb.tools,
            llm,
            prompt=prompt,
            session_id=session_id,
            mode=mode,
            program=program,
            engagement=engagement,
            allow_private_docs=allow_private_docs,
            max_steps=max_steps,
            max_tokens=max_tokens,
            temperature=temperature,
            cancel_event=cancel_event,
        ):
            yield ev

    async def list_sessions(self, *, limit: int = 30, offset: int = 0) -> Dict[str, Any]:
        return await self._run("list_sessions", limit=limit, offset=offset)

    async def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        return await self._run("get_session", session_id)

    async def delete_session(self, session_id: str) -> bool:
        return await self._run("delete_session", session_id)

    async def list_receipts(self, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("list_receipts", **kwargs)

    async def update_engagement(self, slug: str, **kwargs: Any) -> Optional[EngagementRecord]:
        return await self._run("update_engagement", slug, **kwargs)

    async def delete_engagement_artifact(self, slug: str, artifact_id: int) -> bool:
        return await self._run("delete_engagement_artifact", slug, artifact_id)

    async def export_engagement_bundle(
        self, slug: str, out_path: Optional[str | Path] = None
    ) -> Dict[str, Any]:
        return await self._run("export_engagement_bundle", slug, out_path=out_path)

    async def export_ecosystem(self, target: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("export_ecosystem", target, **kwargs)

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

    async def profile_target(self, target: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("profile_target", target, **kwargs)

    async def correlate_attack_chain(self, seed: str, **kwargs: Any) -> Dict[str, Any]:
        return await self._run("correlate_attack_chain", seed, **kwargs)

    async def sync_status(self) -> Dict[str, Any]:
        return await self._run("sync_status")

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
