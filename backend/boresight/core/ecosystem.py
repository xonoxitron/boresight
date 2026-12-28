"""First-class offline `xonoxitron` ecosystem schema builders and JSON Schema validators.

Promotes the six versioned interoperability contracts under `docs/schemas/*.v1.json`
into canonical, 100% offline library functions consumed by CLI (`boresight export`),
REST (`POST /api/v1/export/{target}`), and SDK (`BoresightKB.export_ecosystem`):

  1. `metamorph`            -> `docs/schemas/metamorph.prior-art.v1.json`
  2. `bounty-report-studio` -> `docs/schemas/bounty-report-studio.draft.v1.json`
  3. `ebpf-sentinel`        -> `docs/schemas/ebpf-sentinel.detection-bundle.v1.json`
  4. `bulkhead-kev-catalog` -> `docs/schemas/bulkhead.kev-catalog.v1.json`
  5. `ironforge-cti-pack`   -> `docs/schemas/ironforge.cti-pack.v1.json`
  6. `caisson-pov-seed`     -> `docs/schemas/caisson.pov-seed.v1.json`
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from .. import __version__
from ..config import _default_root, _resolve_packaged_resource
from . import taxonomy as taxonomy_mod
from .tools import ToolError, ToolRuntime
from .workflows import _escape_md_code, _escape_md_inline, hunt_target

logger = logging.getLogger("boresight.ecosystem")

VALID_ECOSYSTEM_TARGETS: Tuple[str, ...] = (
    "metamorph",
    "bounty-report-studio",
    "ebpf-sentinel",
    "bulkhead-kev-catalog",
    "ironforge-cti-pack",
    "caisson-pov-seed",
)

SCHEMA_FILENAMES: Dict[str, str] = {
    "metamorph": "metamorph.prior-art.v1.json",
    "bounty-report-studio": "bounty-report-studio.draft.v1.json",
    "ebpf-sentinel": "ebpf-sentinel.detection-bundle.v1.json",
    "bulkhead-kev-catalog": "bulkhead.kev-catalog.v1.json",
    "ironforge-cti-pack": "ironforge.cti-pack.v1.json",
    "caisson-pov-seed": "caisson.pov-seed.v1.json",
}

_ATTACK_TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CWE_ID_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
_CVE_ID_RE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,7}\b", re.IGNORECASE)
_SEMVER_PREFIX_RE = re.compile(r"^([0-9]+\.[0-9]+\.[0-9]+)")
_KNOWN_PRODUCT_LIBS: Dict[str, Tuple[List[str], List[str]]] = {
    "glibc": (["libc.so"], ["iconv_open", "iconv"]),
    "openssl": (["libssl.so", "libcrypto.so"], ["SSL_CTX_new", "EVP_DecryptUpdate"]),
    "zlib": (["libz.so"], ["inflate", "inflateInit2_"]),
    "curl": (["libcurl.so"], ["curl_easy_perform"]),
    "libcurl": (["libcurl.so"], ["curl_easy_perform"]),
    "sqlite": (["libsqlite3.so"], ["sqlite3_open_v2", "sqlite3_exec"]),
    "expat": (["libexpat.so"], ["XML_Parse"]),
    "libxml2": (["libxml2.so"], ["xmlReadMemory", "xmlParseDocument"]),
    "nginx": (["nginx"], []),
    "openssh": (["sshd", "ssh"], []),
    "xz": (["liblzma.so"], ["lzma_stream_decoder"]),
}

_CLASS_DEFAULT_CWE: Dict[str, str] = {
    "XSS": "CWE-79",
    "CSRF": "CWE-352",
    "SSRF": "CWE-918",
    "SQLI": "CWE-89",
    "IDOR": "CWE-639",
    "RCE": "CWE-94",
    "TRAV": "CWE-22",
    "AUTH": "CWE-287",
    "ACL": "CWE-284",
    "INFO": "CWE-200",
    "REDIR": "CWE-601",
    "LOGIC": "CWE-840",
    "MEM": "CWE-119",
    "DOS": "CWE-400",
    "INJ": "CWE-74",
    "CRYPTO": "CWE-310",
    "CONF": "CWE-16",
}


def _clean_engine_version() -> str:
    m = _SEMVER_PREFIX_RE.match(str(__version__ or "0.4.0"))
    return m.group(1) if m else "0.4.0"


def _resolve_runtime(rt_or_kb: Any) -> ToolRuntime:
    if isinstance(rt_or_kb, ToolRuntime):
        return rt_or_kb
    tools = getattr(rt_or_kb, "tools", None)
    if isinstance(tools, ToolRuntime):
        return tools
    raise TypeError("Expected a ToolRuntime or BoresightKB instance.")


def _clip(text: str, n: int = 180) -> str:
    clean = " ".join((text or "").split())
    return (clean[:n] + "...") if len(clean) > n else clean


def _cvss_band(score: Optional[float]) -> str:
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


def _check_json_type(val: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_check_json_type(val, t) for t in expected)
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


def validate_against_schema(payload: Any, schema: Dict[str, Any], path: str = "$") -> Tuple[bool, List[str]]:
    """Zero-extra-dependency Draft 2020-12 JSON Schema validator for `docs/schemas/*.v1.json`."""
    errors: List[str] = []
    if "const" in schema:
        if payload != schema["const"] or type(payload) is not type(schema["const"]):
            errors.append(f"{path}: expected const {schema['const']!r}, got {payload!r}")
    if "type" in schema and not _check_json_type(payload, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']!r}, got {type(payload).__name__}")
        return False, errors
    if isinstance(payload, str):
        if "minLength" in schema and len(payload) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(payload)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(str(schema["pattern"]), payload):
            errors.append(f"{path}: {payload!r} does not match pattern {schema['pattern']!r}")
    if isinstance(payload, (int, float)) and not isinstance(payload, bool):
        if "minimum" in schema and payload < schema["minimum"]:
            errors.append(f"{path}: {payload} < minimum {schema['minimum']}")
        if "maximum" in schema and payload > schema["maximum"]:
            errors.append(f"{path}: {payload} > maximum {schema['maximum']}")
    if isinstance(payload, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in payload:
                errors.append(f"{path}: missing required key {req!r}")
        addl = schema.get("additionalProperties", True)
        for k, v in payload.items():
            if k in props:
                _, sub_errs = validate_against_schema(v, props[k], f"{path}.{k}")
                errors.extend(sub_errs)
            elif addl is False:
                errors.append(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                _, sub_errs = validate_against_schema(v, addl, f"{path}.{k}")
                errors.extend(sub_errs)
    if isinstance(payload, list):
        if "minItems" in schema and len(payload) < int(schema["minItems"]):
            errors.append(f"{path}: array length {len(payload)} < minItems {schema['minItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(payload):
                _, sub_errs = validate_against_schema(item, item_schema, f"{path}[{idx}]")
                errors.extend(sub_errs)
    return len(errors) == 0, errors


def normalize_target(target: str) -> str:
    key = (target or "").strip().lower().replace("_", "-")
    if key in ("studio", "bounty-studio", "report-studio"):
        key = "bounty-report-studio"
    elif key in ("sentinel", "ebpf"):
        key = "ebpf-sentinel"
    elif key in ("bulkhead", "bulkhead-kev", "kev-catalog"):
        key = "bulkhead-kev-catalog"
    elif key in ("ironforge", "ironforge-cti", "cti-pack"):
        key = "ironforge-cti-pack"
    elif key in ("caisson", "caisson-pov", "pov-seed"):
        key = "caisson-pov-seed"
    if key not in VALID_ECOSYSTEM_TARGETS:
        raise ValueError(
            f"Unsupported ecosystem target {target!r}. Expected one of: {', '.join(VALID_ECOSYSTEM_TARGETS)}."
        )
    return key


def resolve_schema_path(target: str) -> Path:
    key = normalize_target(target)
    fname = SCHEMA_FILENAMES[key]
    root = _default_root()
    return _resolve_packaged_resource(("docs", "schemas", fname), root / "docs" / "schemas" / fname)


def load_ecosystem_schema(target: str) -> Dict[str, Any]:
    """Load the canonical versioned JSON Schema for any supported `xonoxitron` ecosystem target."""
    schema_path = resolve_schema_path(target)
    if not schema_path.is_file():
        raise FileNotFoundError(f"Ecosystem schema file not found: {schema_path}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def validate_ecosystem_payload(target: str, payload: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Validate an exported payload against its canonical `docs/schemas/*.v1.json` contract."""
    schema = load_ecosystem_schema(target)
    return validate_against_schema(payload, schema)


def _compute_empirical_cvss(
    rt: ToolRuntime,
    *,
    report_ids: Sequence[int],
    cve_scores: Sequence[float],
) -> Dict[str, Any]:
    """Compute empirical CVSS directly from local corpus reports and matched CVEs."""
    scores: List[float] = [float(s) for s in cve_scores if s is not None and 0.0 < float(s) <= 10.0]
    source_parts: List[str] = []
    if scores:
        source_parts.append("matched_cves")

    rep_scores: List[float] = []
    for rid in report_ids:
        try:
            rep = rt.db.get_report(int(rid))
        except Exception:
            rep = None
        if rep:
            raw_cvss = rep.get("cvss_score") if rep.get("cvss_score") is not None else rep.get("cvss")
            if raw_cvss is not None:
                val = float(raw_cvss)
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
        "severity_band": _cvss_band(median),
        "source": "+".join(source_parts) or "corpus",
    }


def _safe_hunt(
    rt: ToolRuntime,
    *,
    target: str,
    focus: Optional[str],
    technologies: Sequence[str],
    limit: int,
) -> Dict[str, Any]:
    try:
        return hunt_target(rt, target, focus=focus, tech=list(technologies) or None, limit=limit)
    except Exception:
        return {"summary": {}, "program_history": None}


def build_metamorph_payload(
    rt_or_kb: Any,
    *,
    target: str = "Shopify",
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    protection: str = "ssrf",
    technologies: Optional[Sequence[str]] = None,
    limit: int = 3,
    hunt: Optional[Dict[str, Any]] = None,
    validate: bool = True,
) -> Dict[str, Any]:
    """Build a schema-validated `xonoxitron.metamorph.prior-art.v1` JSON bundle offline."""
    rt = _resolve_runtime(rt_or_kb)
    clean_target = (target or "target").strip()[:200] or "target"
    clean_scenario = (scenario or f"{vuln_class} exposure on {clean_target}").strip()[:500]
    clean_class = (vuln_class or "SSRF").strip()[:80] or "SSRF"
    tech_list = [str(t).strip()[:120] for t in (technologies or []) if str(t).strip()][:15]
    lim = min(max(int(limit or 3), 1), 20)

    if hunt is None:
        hunt = _safe_hunt(
            rt,
            target=clean_target,
            focus=f"{clean_class} {clean_scenario}"[:180],
            technologies=tech_list,
            limit=lim,
        )

    h1_hits = rt.search_engine.hybrid_search(
        clean_scenario, scope="reports", mode="hybrid", alpha=0.55, limit=lim
    ).get("results", [])

    bypasses_res: Dict[str, Any] = {}
    try:
        bp_args: Dict[str, Any] = {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 260}
        if protection and protection.strip():
            bp_args["protection"] = protection.strip()
        bypasses_res = rt.execute("boresight_find_bypasses", bp_args, caller="ecosystem", record_audit=False)["data"]
    except ToolError:
        try:
            bypasses_res = rt.execute(
                "boresight_find_bypasses",
                {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 260},
                caller="ecosystem",
                record_audit=False,
            )["data"]
        except ToolError:
            bypasses_res = {"results": []}

    playbook_res: Dict[str, Any] = {}
    try:
        playbook_res = rt.execute(
            "boresight_get_testing_playbook",
            {"topic": clean_class, "limit": 2, "excerpt_chars": 240},
            caller="ecosystem",
            record_audit=False,
        )["data"]
    except ToolError:
        playbook_res = {}

    cve_audit: Dict[str, Any] = {"results": []}
    if tech_list:
        try:
            cve_audit = rt.execute(
                "boresight_find_cves",
                {"technologies": tech_list, "limit": lim},
                caller="ecosystem",
                record_audit=False,
            )["data"]
        except ToolError:
            cve_audit = {"results": []}

    kev_variants: List[Dict[str, Any]] = []
    for grp in cve_audit.get("results") or []:
        for c in grp.get("cves") or []:
            cid = str(c.get("id") or "").upper()
            if not re.match(r"^CVE-[0-9]{4}-[0-9]{4,7}$", cid):
                continue
            kev_variants.append(
                {
                    "technology": str(grp.get("technology") or ""),
                    "cve_id": cid,
                    "name": c.get("name"),
                    "severity": c.get("severity"),
                    "cvss": c.get("cvss"),
                    "kev": bool(c.get("exploited_in_the_wild") or c.get("in_cisa_kev")),
                    "epss_percent": c.get("exploit_likelihood_percent"),
                    "version_fit": c.get("version_fit"),
                    "has_check": bool(c.get("run") or c.get("has_check")),
                }
            )

    lateral_refs: Dict[str, List[Dict[str, Any]]] = {}
    for src in ("HackTricks", "PayloadsAllTheThings", "Exploit-DB"):
        hits = rt.search_engine.hybrid_search(
            clean_scenario, scope="techniques", source=src, mode="hybrid", limit=2
        ).get("results", [])
        lateral_refs[src] = [
            {
                "id": h["id"],
                "title": str(h.get("title") or h.get("topic") or src),
                "rrf_score": round(float(h.get("rrf_score") or 0.0), 4),
                "url": h.get("url"),
            }
            for h in hits
        ]

    hunt_sum = hunt.get("summary") or {}
    quartiles = hunt_sum.get("payout_quartiles_usd") or hunt.get("payout_quartiles") or {}

    payload: Dict[str, Any] = {
        "schema": "xonoxitron.metamorph.prior-art.v1",
        "source_engine": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": clean_target,
        "scenario": clean_scenario,
        "vuln_class": clean_class,
        "hunt_summary": {
            "total_reports": max(0, int(hunt_sum.get("total_reports") or 0)),
            "total_cves": max(0, int(hunt_sum.get("stack_cves", hunt_sum.get("total_cves", 0)) or 0)),
            "kev_count": max(0, int(hunt_sum.get("kev_cves", hunt_sum.get("kev_count", 0)) or 0)),
            "payout_median_usd": max(0, int(quartiles.get("median") or 0)),
        },
        "prior_art_reports": [
            {
                "report_id": int(r["id"]),
                "program": r.get("program"),
                "severity": r.get("severity"),
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": str(r.get("title") or f"Report #{r['id']}"),
            }
            for r in h1_hits
            if isinstance(r.get("id"), int)
        ],
        "kev_and_cve_variants": kev_variants,
        "defense_bypass_precedents": [
            {
                "report_id": int(b["id"]),
                "program": b.get("program"),
                "got_past": [str(x) for x in (b.get("got_past") or [])],
                "title": str(b.get("title") or f"Report #{b['id']}"),
            }
            for b in (bypasses_res.get("results") or [])
            if isinstance(b.get("id"), int)
        ],
        "often_chained_with": list((playbook_res.get("often_chained_with") or [])[:5]),
        "lateral_references": lateral_refs,
    }

    if validate:
        ok, errs = validate_ecosystem_payload("metamorph", payload)
        if not ok:
            raise ValueError(f"metamorph payload failed schema validation: {'; '.join(errs[:5])}")
    return payload


def build_bounty_report_studio_draft(
    rt_or_kb: Any,
    *,
    program: str = "Shopify",
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    technologies: Optional[Sequence[str]] = None,
    cve_scores: Optional[Sequence[float]] = None,
    limit: int = 3,
    hunt: Optional[Dict[str, Any]] = None,
    validate: bool = True,
) -> Dict[str, Any]:
    """Build a schema-validated `xonoxitron.bounty-report-studio.draft.v1` JSON + Markdown draft offline."""
    rt = _resolve_runtime(rt_or_kb)
    clean_prog = (program or "Target Program").strip()[:200] or "Target Program"
    clean_scenario = (scenario or f"{vuln_class} vulnerability on {clean_prog}").strip()[:500]
    clean_class = (vuln_class or "SSRF").strip()[:80] or "SSRF"
    tech_list = [str(t).strip()[:120] for t in (technologies or []) if str(t).strip()][:15]
    lim = min(max(int(limit or 3), 1), 20)

    if hunt is None:
        hunt = _safe_hunt(
            rt,
            target=clean_prog,
            focus=f"{clean_class} {clean_scenario}"[:180],
            technologies=tech_list,
            limit=lim,
        )

    h1_hits = rt.search_engine.hybrid_search(
        clean_scenario, scope="reports", mode="hybrid", alpha=0.55, limit=lim
    ).get("results", [])

    prog_hist: Dict[str, Any] = hunt.get("program_history") or {}
    if not prog_hist:
        try:
            prog_hist = rt.execute(
                "boresight_get_program_history",
                {"program": clean_prog, "limit": 5},
                caller="ecosystem",
                record_audit=False,
            )["data"]
        except ToolError:
            prog_hist = {}

    cwe_hits = rt.search_engine.hybrid_search(
        f"{clean_class} {clean_scenario}", scope="techniques", source="MITRE-CWE", limit=2
    ).get("results", [])
    owasp_fix = rt.search_engine.hybrid_search(
        f"{clean_class} prevention remediation allowlist",
        scope="techniques",
        source="OWASP-CheatSheets",
        limit=2,
    ).get("results", [])
    wstg_qa = rt.search_engine.hybrid_search(
        f"testing for {clean_class} {clean_scenario}",
        scope="techniques",
        source="OWASP-WSTG",
        limit=2,
    ).get("results", [])

    def _sorted_quantile(vals: Sequence[int], q: float) -> int:
        if len(vals) == 1:
            return int(vals[0])
        pos = q * (len(vals) - 1)
        lo = int(pos)
        hi = min(lo + 1, len(vals) - 1)
        frac = pos - lo
        return int(round(vals[lo] + frac * (vals[hi] - vals[lo])))

    def _pos_int(val: Any) -> Optional[int]:
        if val is None or isinstance(val, bool):
            return None
        try:
            n = int(round(float(val)))
        except (TypeError, ValueError):
            return None
        return n if n > 0 else None

    bounties = sorted(
        n for n in (_pos_int(r.get("bounty_usd")) for r in h1_hits) if n is not None
    )
    hunt_sum = hunt.get("summary") or {}
    quartiles = hunt_sum.get("payout_quartiles_usd") or hunt.get("payout_quartiles") or {}
    q_p25 = _pos_int(quartiles.get("p25"))
    q_med = _pos_int(quartiles.get("median"))
    q_p75 = _pos_int(quartiles.get("p75"))
    q_max = _pos_int(quartiles.get("max"))
    has_coherent_quartiles = (
        q_p25 is not None
        and q_med is not None
        and q_p75 is not None
        and q_max is not None
        and q_p25 <= q_med <= q_p75 <= q_max
    )

    # Always compute (p25, median, p75, max) from ONE single distribution so p25 <= median <= p75 <= max.
    if bounties and (len(bounties) >= 4 or not has_coherent_quartiles):
        p25_bounty: Optional[int] = _sorted_quantile(bounties, 0.25)
        median_bounty: Optional[int] = _sorted_quantile(bounties, 0.50)
        p75_bounty: Optional[int] = _sorted_quantile(bounties, 0.75)
        max_bounty: Optional[int] = bounties[-1]
    elif has_coherent_quartiles:
        p25_bounty = q_p25
        median_bounty = q_med
        p75_bounty = q_p75
        max_bounty = q_max
    else:
        q_vals = sorted(v for v in (q_p25, q_med, q_p75, q_max) if v is not None)
        if q_vals:
            p25_bounty = _sorted_quantile(q_vals, 0.25)
            median_bounty = _sorted_quantile(q_vals, 0.50)
            p75_bounty = _sorted_quantile(q_vals, 0.75)
            max_bounty = q_vals[-1]
        else:
            p25_bounty = None
            median_bounty = None
            p75_bounty = None
            max_bounty = None

    cdef = taxonomy_mod.class_of(clean_class)
    cwe_fn = getattr(taxonomy_mod, "cwe_for_weakness", None)
    class_for_cwe_fn = getattr(taxonomy_mod, "class_for_cwe", None)
    explicit_class_cwes = _CWE_ID_RE.findall(clean_class)

    cwe_code: Optional[str] = None
    cwe_label: str = cdef.name if cdef.id != taxonomy_mod.OTHER.id else clean_class

    if explicit_class_cwes:
        cwe_code = explicit_class_cwes[0].upper()
        for hit in cwe_hits:
            htitle = str(hit.get("title") or "")
            if cwe_code in htitle.upper():
                cwe_label = htitle
                break
    else:
        # Only accept a MITRE-CWE search hit if it matches the requested vuln_class taxonomy.
        for hit in cwe_hits:
            htitle = str(hit.get("title") or "")
            found = _CWE_ID_RE.findall(htitle)
            if not found:
                continue
            cand = found[0].upper()
            if cdef.id == taxonomy_mod.OTHER.id:
                cwe_code = cand
                cwe_label = htitle
                break
            if callable(class_for_cwe_fn) and class_for_cwe_fn(cand) == cdef.id:
                cwe_code = cand
                cwe_label = htitle
                break

    if not cwe_code:
        for cand_raw in _CWE_ID_RE.findall(clean_scenario):
            cand = cand_raw.upper()
            if cdef.id == taxonomy_mod.OTHER.id or (
                callable(class_for_cwe_fn) and class_for_cwe_fn(cand) == cdef.id
            ):
                cwe_code = cand
                break

    if not cwe_code:
        mapped = str(cwe_fn(clean_class) or "") if callable(cwe_fn) else ""
        if re.match(r"^CWE-[0-9]+$", mapped):
            cwe_code = mapped
        else:
            cwe_code = _CLASS_DEFAULT_CWE.get(cdef.id, "CWE-200")
        if cdef.id != taxonomy_mod.OTHER.id:
            cwe_label = cdef.name

    inferred_cve_scores: List[float] = list(cve_scores or [])
    if not inferred_cve_scores:
        for grp in hunt.get("stack_cves") or []:
            for c in grp.get("cves") or []:
                if c.get("cvss") is not None:
                    inferred_cve_scores.append(float(c["cvss"]))

    empirical_cvss = _compute_empirical_cvss(
        rt,
        report_ids=[int(r["id"]) for r in h1_hits if isinstance(r.get("id"), int)],
        cve_scores=inferred_cve_scores,
    )
    cvss_display = (
        f"Empirical Median `{empirical_cvss['median_score']:.1f}` ({empirical_cvss['severity_band'].upper()}, "
        f"max `{empirical_cvss['max_score']:.1f}`, n={empirical_cvss['sample_size']} via `{empirical_cvss['source']}`)"
        if empirical_cvss["median_score"] is not None
        else "Unscored in matched precedents (calculate verified CVSS v3.1 vector for target scope)"
    )

    prog_name = str(prog_hist.get("program") or clean_prog)
    prog_total = max(0, int(prog_hist.get("total_reports") or 0))
    prog_bounties = max(0.0, float(prog_hist.get("bounties_usd") or 0.0))

    safe_scen_hdr = _escape_md_inline(clean_scenario, 240)
    safe_prog_code = _escape_md_code(prog_name, 120)
    safe_cls_code = _escape_md_code(clean_class, 80)
    safe_cwe_lbl = _escape_md_inline(cwe_label, 140)

    lines: List[str] = [
        f"# [DRAFT] {safe_scen_hdr}",
        "",
        "<!-- Pre-filled offline by Boresight for xonoxitron/bounty-report-studio -->",
        "",
        "| Field | Pre-Filled Empirical Value |",
        "| :--- | :--- |",
        f"| **Target Program** | `{safe_prog_code}` ({prog_total} disclosed reports, `${int(prog_bounties):,}` historic total) |",
        f"| **Vulnerability Class** | `{safe_cls_code}` |",
        f"| **Primary CWE** | `{cwe_code}` ({safe_cwe_lbl}) |",
        f"| **Empirical Corpus CVSS** | {cvss_display} |",
        f"| **Empirical Precedent Payout** | Median: `{f'${median_bounty:,}' if median_bounty else 'n/a'}` | Max: `{f'${max_bounty:,}' if max_bounty else 'n/a'}` |",
        "",
        "## 1. Summary",
        f"{safe_scen_hdr}. Complete affected asset URL, tenant scope, and minimal non-destructive verification evidence prior to submission.",
        "",
        "## 2. Duplicate & Prior-Art Collision Radar (Check Before Submitting)",
    ]
    prior_art: List[Dict[str, Any]] = []
    for r in h1_hits:
        if not isinstance(r.get("id"), int):
            continue
        b = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
        rtitle = str(r.get("title") or f"Report #{r['id']}")
        lines.append(
            f"- **#{r['id']}** [{_escape_md_inline(r.get('program') or 'unknown', 60)} | {r.get('severity') or 'n/a'} | {b}] "
            f"{_escape_md_inline(rtitle, 160)} (rrf={float(r.get('rrf_score') or 0):.4f})"
        )
        prior_art.append(
            {
                "report_id": int(r["id"]),
                "program": r.get("program"),
                "severity": r.get("severity"),
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": rtitle,
            }
        )

    lines.extend(
        [
            "",
            "## 3. Steps to Reproduce (Operator Checklist)",
            "1. Confirm target asset is explicitly in-scope under the program security policy.",
            "2. Record request/response pair demonstrating the security boundary violation in an authorized sandbox.",
            "3. Explain clearly how this finding differs from the prior-art reports listed in Section 2.",
            "",
            "## 4. Recommended Remediation (OWASP CheatSheets)",
        ]
    )
    owasp_out: List[Dict[str, Any]] = []
    for item in owasp_fix:
        ititle = str(item.get("title") or "OWASP Remediation")
        snip = _clip(str(item.get("snippet") or ""), 200)
        lines.append(f"- **{_escape_md_inline(ititle, 140)}**")
        if item.get("url"):
            lines.append(f"  - Reference: `{_escape_md_code(item['url'], 220)}`")
        lines.append(f"  - Guidance: {_escape_md_inline(snip, 220)}")
        owasp_out.append({"title": ititle, "url": item.get("url"), "snippet": snip})

    lines.extend(["", "## 5. Regression Verification Plan (OWASP WSTG)"])
    wstg_out: List[Dict[str, Any]] = []
    for item in wstg_qa:
        ititle = str(item.get("title") or "OWASP WSTG Verification")
        snip = _clip(str(item.get("snippet") or ""), 180)
        lines.append(f"- **{_escape_md_inline(ititle, 140)}**: {_escape_md_inline(snip, 200)}")
        wstg_out.append({"title": ititle, "snippet": snip})

    md_text = "\n".join(lines) + "\n"
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    date_utc = now_dt.strftime("%Y-%m-%d")

    # Map empirical CVSS band to a valid CVSS v3.1 base metric vector for Bounty Report Studio
    med_score = empirical_cvss.get("median_score")
    if isinstance(med_score, (int, float)) and med_score >= 9.0:
        cvss_obj = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "N"}
    elif isinstance(med_score, (int, float)) and med_score >= 7.0:
        cvss_obj = {"AV": "N", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"}
    elif isinstance(med_score, (int, float)) and med_score >= 4.0:
        cvss_obj = {"AV": "N", "AC": "L", "PR": "L", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "N"}
    else:
        cvss_obj = {"AV": "N", "AC": "H", "PR": "L", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"}

    brs_title = clean_scenario if len(clean_scenario) >= 10 else f"{clean_class} in {prog_name}: {clean_scenario}"
    if len(brs_title) < 10:
        brs_title = f"{clean_class} Security Finding in {prog_name}"
    cves_in_scen = sorted({m.upper() for m in _CVE_ID_RE.findall(clean_scenario)})
    remed_imm = (
        "; ".join(f"{x['title']}: {x['snippet']}" for x in owasp_out[:2])
        if owasp_out
        else f"Apply strict input/boundary validation for {cwe_code} ({cwe_label})."
    )
    remed_arch = (
        "; ".join(f"{x['title']}: {x['snippet']}" for x in wstg_out[:2])
        if wstg_out
        else "Add automated negative security regression tests covering this trust boundary."
    )
    payout_note = (
        f"Empirical HackerOne precedent median bounty: ${median_bounty:,} (max ${max_bounty:,})."
        if median_bounty and max_bounty
        else f"Empirical corpus CVSS median: {cvss_display}."
    )
    brs_report: Dict[str, Any] = {
        "dateUtc": date_utc,
        "programId": "hackerone",
        "program": prog_name,
        "vector": "crypto" if clean_class.upper() == "CRYPTO" else "offsec",
        "cwe": f"{cwe_code}: {cwe_label}" if cwe_label and cwe_code not in cwe_label else cwe_code,
        "title": brs_title[:240],
        "tldr": f"{clean_scenario}. Grounded against {len(prior_art)} local HackerOne prior-art disclosures ({cwe_code}).",
        "businessImpact": payout_note,
        "steps": [
            "Confirm the target asset is explicitly in-scope under the program security policy.",
            "Record a minimal non-destructive request/response proof demonstrating the trust boundary violation in an authorized environment.",
            f"Verify novelty against {len(prior_art)} local prior-art reports before submission.",
        ],
        "remediationImmediate": remed_imm[:800],
        "remediationArch": remed_arch[:800],
        "cvss": cvss_obj,
        "attest": {"scope": True, "minimal": True, "noPii": True, "cleanup": True},
    }
    if cves_in_scen:
        brs_report["cve"] = ", ".join(cves_in_scen[:5])

    payload: Dict[str, Any] = {
        "schema": "xonoxitron.bounty-report-studio.draft.v1",
        "source_engine": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": now_iso,
        "program": {
            "name": prog_name,
            "total_reports": prog_total,
            "bounties_usd": round(prog_bounties, 2),
        },
        "title": clean_scenario,
        "vuln_class": clean_class,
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
        "bounty_report_studio_report": brs_report,
        "markdown": md_text,
    }

    if validate:
        ok, errs = validate_ecosystem_payload("bounty-report-studio", payload)
        if not ok:
            raise ValueError(f"bounty-report-studio payload failed schema validation: {'; '.join(errs[:5])}")
    return payload


def build_ebpf_sentinel_bundle(
    rt_or_kb: Any,
    *,
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    limit: int = 3,
    validate: bool = True,
) -> Tuple[Dict[str, Any], str]:
    """Build a schema-validated `xonoxitron.ebpf-sentinel.detection-bundle.v1` bundle and YAML string offline."""
    rt = _resolve_runtime(rt_or_kb)
    clean_scenario = (scenario or f"{vuln_class} runtime exploitation detection").strip()[:500]
    clean_class = (vuln_class or "SSRF").strip()[:80] or "SSRF"
    lim = min(max(int(limit or 3), 1), 20)

    attack_hits = rt.search_engine.hybrid_search(
        f"{clean_scenario} cloud metadata credential access",
        scope="techniques",
        source="MITRE-ATTACK",
        limit=lim,
    ).get("results", [])
    sigma_hits = rt.search_engine.hybrid_search(
        f"{clean_class} {clean_scenario} web request alert",
        scope="techniques",
        source="SigmaHQ",
        limit=lim,
    ).get("results", [])
    gtfo_hits = rt.search_engine.hybrid_search(
        "reverse shell network outbound file read",
        scope="techniques",
        source="GTFOBins",
        limit=2,
    ).get("results", [])

    tids: List[str] = []
    attack_out: List[Dict[str, Any]] = []
    for item in attack_hits:
        title_s = str(item.get("title") or "ATT&CK Technique")
        found = _ATTACK_TID_RE.findall(title_s)
        tid = found[0] if found else "UNMAPPED"
        if tid != "UNMAPPED" and tid not in tids:
            tids.append(tid)
        entry: Dict[str, Any] = {
            "technique_id": tid,
            "title": title_s,
            "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
        }
        if item.get("url"):
            entry["reference"] = str(item["url"])
        attack_out.append(entry)

    sigma_out: List[Dict[str, Any]] = []
    for item in sigma_hits:
        entry = {
            "boresight_tech_id": item["id"],
            "title": str(item.get("title") or "SigmaHQ Rule"),
            "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
        }
        if item.get("url"):
            entry["reference"] = str(item["url"])
        sigma_out.append(entry)

    gtfo_out = [
        {"boresight_tech_id": item["id"], "title": str(item.get("title") or "GTFOBins")}
        for item in gtfo_hits
    ]

    bundle: Dict[str, Any] = {
        "schema": "xonoxitron.ebpf-sentinel.detection-bundle.v1",
        "generated_by": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scenario": clean_scenario,
        "vuln_class": clean_class,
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

    if validate:
        ok, errs = validate_ecosystem_payload("ebpf-sentinel", bundle)
        if not ok:
            raise ValueError(f"ebpf-sentinel payload failed schema validation: {'; '.join(errs[:5])}")

    yaml_text = yaml.safe_dump(bundle, sort_keys=False, allow_unicode=True)
    return bundle, yaml_text


def _slug_token(raw: str, fallback: str = "generic") -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", (raw or "").strip().lower()).strip("-.")
    return cleaned[:80] or fallback


def _product_to_purl_and_libs(
    product: Optional[str],
    vendor: Optional[str] = None,
    version: Optional[str] = None,
) -> Tuple[str, List[str], List[str]]:
    prod_slug = _slug_token(product or vendor or "unknown", "unknown")
    vend_slug = _slug_token(vendor or "", "")
    if prod_slug in _KNOWN_PRODUCT_LIBS:
        libs, syms = _KNOWN_PRODUCT_LIBS[prod_slug]
        eco = "deb/debian" if prod_slug in ("glibc", "openssl", "zlib", "expat", "libxml2", "sqlite", "xz") else "generic"
        purl = f"pkg:{eco}/{prod_slug}" + (f"@{version}" if version else "")
        return purl, list(libs), list(syms)
    ns = f"{vend_slug}/" if vend_slug and vend_slug != prod_slug else ""
    purl = f"pkg:generic/{ns}{prod_slug}" + (f"@{version}" if version else "")
    lib_patterns = [f"lib{prod_slug}.so", prod_slug] if prod_slug != "unknown" else ["unknown"]
    return purl, lib_patterns, []


def _collect_cves_for_suite(
    rt: ToolRuntime,
    *,
    scenario: str,
    technologies: Sequence[str],
    limit: int,
    prefer_kev: bool = False,
) -> List[Dict[str, Any]]:
    """Collect matching CVE rows from `boresight.db` strictly offline."""
    seen: Dict[str, Dict[str, Any]] = {}

    # 1) Explicit CVE IDs mentioned in scenario or technologies
    for raw_cid in _CVE_ID_RE.findall(f"{scenario} {' '.join(technologies)}"):
        cid = raw_cid.upper()
        if cid in seen:
            continue
        row = rt.db.fetchone(
            "SELECT id, name, severity, description, vendor, product, cvss, cwe, kev, kev_added, epss, template "
            "FROM cves WHERE upper(id) = ? LIMIT 1",
            (cid,),
        )
        if row:
            seen[str(row["id"]).upper()] = dict(row)

    # 2) Technology-matched CVEs via boresight_find_cves
    if technologies and len(seen) < limit:
        try:
            audit = rt.execute(
                "boresight_find_cves",
                {"technologies": list(technologies), "limit": limit},
                caller="ecosystem",
                record_audit=False,
            )["data"]
            for grp in audit.get("results") or []:
                for c in grp.get("cves") or []:
                    cid = str(c.get("id") or "").upper()
                    if not re.match(r"^CVE-[0-9]{4}-[0-9]{4,7}$", cid) or cid in seen:
                        continue
                    row = rt.db.fetchone(
                        "SELECT id, name, severity, description, vendor, product, cvss, cwe, kev, kev_added, epss, template "
                        "FROM cves WHERE upper(id) = ? LIMIT 1",
                        (cid,),
                    )
                    if row:
                        seen[cid] = dict(row)
                    if len(seen) >= limit:
                        break
        except ToolError:
            pass

    # 3) Hybrid search across cves scope
    if scenario and len(seen) < limit:
        try:
            c_hits = rt.search_engine.hybrid_search(
                scenario, scope="cves", mode="hybrid", limit=limit
            ).get("results", [])
            for h in c_hits:
                cid = str(h.get("id") or "").upper()
                if not re.match(r"^CVE-[0-9]{4}-[0-9]{4,7}$", cid) or cid in seen:
                    continue
                row = rt.db.fetchone(
                    "SELECT id, name, severity, description, vendor, product, cvss, cwe, kev, kev_added, epss, template "
                    "FROM cves WHERE upper(id) = ? LIMIT 1",
                    (cid,),
                )
                if row:
                    seen[cid] = dict(row)
                if len(seen) >= limit:
                    break
        except Exception as exc:
            logger.debug("Ecosystem hybrid CVE search fallback skipped: %s", exc)

    # 4) Fallback to highest-priority KEV / EPSS CVEs in local DB when still under limit
    if len(seen) < limit:
        order_sql = (
            "ORDER BY kev DESC, COALESCE(epss, 0.0) DESC, COALESCE(cvss, 0.0) DESC, id DESC"
            if prefer_kev
            else "ORDER BY kev DESC, COALESCE(cvss, 0.0) DESC, COALESCE(epss, 0.0) DESC, id DESC"
        )
        try:
            rows = rt.db.fetchall(
                "SELECT id, name, severity, description, vendor, product, cvss, cwe, kev, kev_added, epss, template "
                f"FROM cves {order_sql} LIMIT ?",
                (limit * 2,),
            )
            for row in rows:
                cid = str(row["id"]).upper()
                if not re.match(r"^CVE-[0-9]{4}-[0-9]{4,7}$", cid) or cid in seen:
                    continue
                seen[cid] = dict(row)
                if len(seen) >= limit:
                    break
        except Exception as exc:
            logger.debug("Ecosystem DB CVE priority fallback skipped: %s", exc)

    items = list(seen.values())
    if prefer_kev:
        items.sort(
            key=lambda r: (
                0 if r.get("kev") else 1,
                -float(r.get("epss") or 0.0),
                -float(r.get("cvss") or 0.0),
                str(r.get("id") or ""),
            )
        )
    return items[:limit]


def build_bulkhead_kev_catalog(
    rt_or_kb: Any,
    *,
    target: str = "host",
    scenario: str = "",
    technologies: Optional[Sequence[str]] = None,
    limit: int = 20,
    validate: bool = True,
) -> Dict[str, Any]:
    """Build a schema-validated `xonoxitron.bulkhead.kev-catalog.v1` JSON catalog directly consumable by `BULKHEAD`."""
    rt = _resolve_runtime(rt_or_kb)
    tech_list = [str(t).strip()[:120] for t in (technologies or []) if str(t).strip()][:15]
    lim = min(max(int(limit or 20), 1), 500)
    query_str = " ".join(p for p in (scenario or "", target if target and target != "Shopify" else "") if p).strip()

    cve_rows = _collect_cves_for_suite(
        rt,
        scenario=query_str,
        technologies=tech_list,
        limit=lim,
        prefer_kev=True,
    )

    advisories: List[Dict[str, Any]] = []
    for row in cve_rows:
        cid = str(row["id"]).upper()
        purl, lib_patterns, vuln_syms = _product_to_purl_and_libs(
            row.get("product") or row.get("name"),
            row.get("vendor"),
        )
        advisories.append(
            {
                "cve_id": cid,
                "kev_catalog_entry": bool(row.get("kev")),
                "purl": purl,
                "library_patterns": lib_patterns,
                "vulnerable_symbols": vuln_syms,
                "affected_build_ids": [],
            }
        )

    payload: Dict[str, Any] = {
        "schema": "xonoxitron.bulkhead.kev-catalog.v1",
        "source_engine": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "advisories": advisories,
        "trusted_elf_build_ids": [],
    }

    if validate:
        ok, errs = validate_ecosystem_payload("bulkhead-kev-catalog", payload)
        if not ok:
            raise ValueError(f"bulkhead-kev-catalog payload failed schema validation: {'; '.join(errs[:5])}")
    return payload


def build_ironforge_cti_pack(
    rt_or_kb: Any,
    *,
    target: str = "Shopify",
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    protection: str = "ssrf",
    technologies: Optional[Sequence[str]] = None,
    limit: int = 5,
    validate: bool = True,
) -> Dict[str, Any]:
    """Build an unsigned schema-validated `xonoxitron.ironforge.cti-pack.v1` CTI property pack for human signing."""
    rt = _resolve_runtime(rt_or_kb)
    clean_target = (target or "target").strip()[:200] or "target"
    clean_class = (vuln_class or "SSRF").strip()[:80] or "SSRF"
    clean_scenario = (scenario or f"{clean_class} exposure on {clean_target}").strip()[:500]
    tech_list = [str(t).strip()[:120] for t in (technologies or []) if str(t).strip()][:15]
    lim = min(max(int(limit or 5), 1), 25)

    cve_rows = _collect_cves_for_suite(
        rt,
        scenario=f"{clean_class} {clean_scenario}",
        technologies=tech_list,
        limit=lim,
        prefer_kev=True,
    )
    cve_ids = [str(r["id"]).upper() for r in cve_rows]
    has_kev = any(bool(r.get("kev")) for r in cve_rows)

    cwe_ids: List[str] = []
    for r in cve_rows:
        for cw in _CWE_ID_RE.findall(str(r.get("cwe") or "")):
            u = cw.upper()
            if u not in cwe_ids:
                cwe_ids.append(u)
    for cw in _CWE_ID_RE.findall(f"{clean_class} {clean_scenario}"):
        u = cw.upper()
        if u not in cwe_ids:
            cwe_ids.append(u)
    if not cwe_ids:
        cdef = taxonomy_mod.class_of(clean_class)
        cwe_ids.append(_CLASS_DEFAULT_CWE.get(cdef.id, "CWE-200"))

    bypasses_res: Dict[str, Any] = {"results": []}
    try:
        bp_args: Dict[str, Any] = {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 240}
        if protection and protection.strip():
            bp_args["protection"] = protection.strip()
        bypasses_res = rt.execute("boresight_find_bypasses", bp_args, caller="ecosystem", record_audit=False)["data"]
    except ToolError:
        try:
            bypasses_res = rt.execute(
                "boresight_find_bypasses",
                {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 240},
                caller="ecosystem",
                record_audit=False,
            )["data"]
        except ToolError:
            bypasses_res = {"results": []}

    wstg_hits = rt.search_engine.hybrid_search(
        f"{clean_class} {clean_scenario}",
        scope="techniques",
        source="OWASP-WSTG",
        limit=lim,
    ).get("results", [])
    if not wstg_hits:
        wstg_hits = rt.search_engine.hybrid_search(
            f"{clean_class} {clean_scenario}",
            scope="techniques",
            source="OWASP-CheatSheets",
            limit=lim,
        ).get("results", [])

    pack_slug = _slug_token(f"{clean_class}-{clean_target}", "cti-pack")
    source_uri = (
        f"boresight://cve/{cve_ids[0]}"
        if cve_ids
        else f"boresight://cti-pack/{pack_slug}"
    )

    payload: Dict[str, Any] = {
        "schema": "xonoxitron.ironforge.cti-pack.v1",
        "source_engine": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pack_id": f"boresight-cti-{pack_slug}",
        "corpus_kind": "CISA_KEV" if has_kev else "SIGNED_CTI_PROPERTY_PACK",
        "source_uri": source_uri,
        "requires_human_signature": True,
        "cve_ids": cve_ids,
        "cwe_ids": cwe_ids,
        "property_class_hint": clean_class,
        "bypass_vectors": [
            {
                "report_id": int(b["id"]),
                "program": b.get("program"),
                "got_past": [str(x) for x in (b.get("got_past") or [])],
                "title": str(b.get("title") or f"Report #{b['id']}"),
            }
            for b in (bypasses_res.get("results") or [])
            if isinstance(b.get("id"), int)
        ],
        "owasp_wstg_checks": [
            {
                "title": str(w.get("title") or "OWASP Verification Check"),
                "url": w.get("url"),
                "snippet": _clip(str(w.get("snippet") or ""), 200),
            }
            for w in wstg_hits
        ],
    }

    if validate:
        ok, errs = validate_ecosystem_payload("ironforge-cti-pack", payload)
        if not ok:
            raise ValueError(f"ironforge-cti-pack payload failed schema validation: {'; '.join(errs[:5])}")
    return payload


def build_caisson_pov_seed(
    rt_or_kb: Any,
    *,
    target: str = "Shopify",
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    protection: str = "ssrf",
    technologies: Optional[Sequence[str]] = None,
    limit: int = 5,
    validate: bool = True,
) -> Dict[str, Any]:
    """Build a schema-validated `xonoxitron.caisson.pov-seed.v1` PoV seed bundle offline."""
    rt = _resolve_runtime(rt_or_kb)
    clean_target = (target or "target").strip()[:200] or "target"
    clean_class = (vuln_class or "SSRF").strip()[:80] or "SSRF"
    clean_scenario = (scenario or f"{clean_class} exposure on {clean_target}").strip()[:500]
    tech_list = [str(t).strip()[:120] for t in (technologies or []) if str(t).strip()][:15]
    lim = min(max(int(limit or 5), 1), 25)

    cve_rows = _collect_cves_for_suite(
        rt,
        scenario=f"{clean_class} {clean_scenario}",
        technologies=tech_list,
        limit=lim,
        prefer_kev=True,
    )
    primary = cve_rows[0] if cve_rows else None
    primary_cve = str(primary["id"]).upper() if primary else None
    kev_entry = bool(primary.get("kev")) if primary else False
    disclosure_date: Optional[str] = None
    if primary:
        if primary.get("kev_added"):
            disclosure_date = str(primary["kev_added"])[:10]
        elif primary_cve:
            m_yr = re.match(r"^CVE-([0-9]{4})-", primary_cve)
            if m_yr:
                disclosure_date = f"{m_yr.group(1)}-01-01"

    purl_prod = (
        (primary.get("product") if primary else None)
        or (tech_list[0].split()[0] if tech_list else None)
        or clean_target
    )
    purl_vend = primary.get("vendor") if primary else None
    target_purl, _, _ = _product_to_purl_and_libs(purl_prod, purl_vend)

    cwe_ids: List[str] = []
    for r in cve_rows:
        for cw in _CWE_ID_RE.findall(str(r.get("cwe") or "")):
            u = cw.upper()
            if u not in cwe_ids:
                cwe_ids.append(u)
    if not cwe_ids:
        cdef = taxonomy_mod.class_of(clean_class)
        cwe_ids.append(_CLASS_DEFAULT_CWE.get(cdef.id, "CWE-200"))

    attack_hits = rt.search_engine.hybrid_search(
        f"{clean_class} {clean_scenario}",
        scope="techniques",
        source="MITRE-ATTACK",
        limit=lim,
    ).get("results", [])
    attack_ids: List[str] = []
    for item in attack_hits:
        for tid in _ATTACK_TID_RE.findall(f"{item.get('title') or ''} {item.get('snippet') or ''}"):
            if tid not in attack_ids:
                attack_ids.append(tid)

    nuclei_templates: List[Dict[str, Any]] = []
    for r in cve_rows:
        tpl = str(r.get("template") or "").strip()
        if tpl:
            nuclei_templates.append(
                {
                    "cve_id": str(r["id"]).upper(),
                    "name": r.get("name"),
                    "severity": r.get("severity"),
                    "template": tpl[:4096],
                }
            )

    bypasses_res: Dict[str, Any] = {"results": []}
    try:
        bp_args: Dict[str, Any] = {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 280}
        if protection and protection.strip():
            bp_args["protection"] = protection.strip()
        bypasses_res = rt.execute("boresight_find_bypasses", bp_args, caller="ecosystem", record_audit=False)["data"]
    except ToolError:
        try:
            bypasses_res = rt.execute(
                "boresight_find_bypasses",
                {"blocked_by": clean_scenario[:200], "limit": lim, "excerpt_chars": 280},
                caller="ecosystem",
                record_audit=False,
            )["data"]
        except ToolError:
            bypasses_res = {"results": []}

    h1_mutations: List[Dict[str, Any]] = []
    for b in bypasses_res.get("results") or []:
        if not isinstance(b.get("id"), int):
            continue
        h1_mutations.append(
            {
                "report_id": int(b["id"]),
                "program": b.get("program"),
                "got_past": [str(x) for x in (b.get("got_past") or [])],
                "title": str(b.get("title") or f"Report #{b['id']}"),
                "excerpt": _clip(str(b.get("excerpt") or b.get("snippet") or ""), 280),
            }
        )

    payload: Dict[str, Any] = {
        "schema": "xonoxitron.caisson.pov-seed.v1",
        "source_engine": f"boresight/{_clean_engine_version()}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "untrusted_pov_input_only": True,
        "cve_id": primary_cve,
        "disclosure_date": disclosure_date,
        "kev_catalog_entry": kev_entry,
        "target_purl": target_purl,
        "vuln_class": clean_class,
        "cwe_ids": cwe_ids,
        "attack_ids": attack_ids,
        "nuclei_request_templates": nuclei_templates,
        "h1_bypass_mutations": h1_mutations,
        "suggested_max_input_bytes": 65_536,
    }

    if validate:
        ok, errs = validate_ecosystem_payload("caisson-pov-seed", payload)
        if not ok:
            raise ValueError(f"caisson-pov-seed payload failed schema validation: {'; '.join(errs[:5])}")
    return payload


def export_ecosystem(
    rt_or_kb: Any,
    target: str,
    *,
    program: str = "Shopify",
    scenario: str = "SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
    vuln_class: str = "SSRF",
    protection: str = "ssrf",
    technologies: Optional[Sequence[str]] = None,
    limit: int = 3,
    validate: bool = True,
) -> Dict[str, Any]:
    """Unified offline ecosystem exporter across all six `xonoxitron` suite targets."""
    key = normalize_target(target)
    if key == "metamorph":
        payload = build_metamorph_payload(
            rt_or_kb,
            target=program,
            scenario=scenario,
            vuln_class=vuln_class,
            protection=protection,
            technologies=technologies,
            limit=limit,
            validate=validate,
        )
        return {
            "target": key,
            "schema": payload["schema"],
            "validated": bool(validate),
            "payload": payload,
        }
    if key == "bounty-report-studio":
        payload = build_bounty_report_studio_draft(
            rt_or_kb,
            program=program,
            scenario=scenario,
            vuln_class=vuln_class,
            technologies=technologies,
            limit=limit,
            validate=validate,
        )
        return {
            "target": key,
            "schema": payload["schema"],
            "validated": bool(validate),
            "payload": payload,
            "markdown": payload["markdown"],
        }
    if key == "bulkhead-kev-catalog":
        payload = build_bulkhead_kev_catalog(
            rt_or_kb,
            target=program,
            scenario=scenario,
            technologies=technologies,
            limit=limit,
            validate=validate,
        )
        return {
            "target": key,
            "schema": payload["schema"],
            "validated": bool(validate),
            "payload": payload,
        }
    if key == "ironforge-cti-pack":
        payload = build_ironforge_cti_pack(
            rt_or_kb,
            target=program,
            scenario=scenario,
            vuln_class=vuln_class,
            protection=protection,
            technologies=technologies,
            limit=limit,
            validate=validate,
        )
        return {
            "target": key,
            "schema": payload["schema"],
            "validated": bool(validate),
            "payload": payload,
        }
    if key == "caisson-pov-seed":
        payload = build_caisson_pov_seed(
            rt_or_kb,
            target=program,
            scenario=scenario,
            vuln_class=vuln_class,
            protection=protection,
            technologies=technologies,
            limit=limit,
            validate=validate,
        )
        return {
            "target": key,
            "schema": payload["schema"],
            "validated": bool(validate),
            "payload": payload,
        }
    bundle, yaml_text = build_ebpf_sentinel_bundle(
        rt_or_kb,
        scenario=scenario,
        vuln_class=vuln_class,
        limit=limit,
        validate=validate,
    )
    return {
        "target": key,
        "schema": bundle["schema"],
        "validated": bool(validate),
        "payload": bundle,
        "yaml": yaml_text,
    }
