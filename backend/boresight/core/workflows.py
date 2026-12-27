"""First-class Boresight operator workflows: Target Attack Dossier (`hunt_target`),
Scanner/SBOM/Ecosystem Enrichment (`enrich_findings`), and Deterministic Diff (`diff_findings`).

100% offline: operates purely against the local SQLite + FTS5 + Int8 vector KB.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import inspect
import io
import json
import re
import time
import urllib.parse
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import yaml
from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from .. import APP_NAME, __version__
from . import cves as cve_mod
from .taxonomy import class_of

if TYPE_CHECKING:
    from .tools import ToolRuntime

MAX_ENRICH_BYTES = 10 * 1024 * 1024  # 10 MiB hard upload cap
_MAX_ENRICH_FINDINGS = 250

_DTD_OR_ENTITY_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_PURL_RE = re.compile(r"^pkg:([a-z0-9._+-]+)/([^@#?]+?)(?:@([^#?]+))?(?:[?#].*)?$", re.IGNORECASE)
_HIGH_VALUE_HOST_RE = re.compile(
    r"(?:^|[.-])(admin|api|auth|sso|login|oauth|graphql|internal|staging|stage|dev|qa|beta|uat|corp|vpn|portal|dashboard|webhook|upload|cms|jenkins|gitlab|grafana|kibana|metrics|vault|consul|k8s)(?:[.-]|$)",
    re.IGNORECASE,
)

_PRIORITY_ORDER = {"P0-KEV": 0, "P1-HIGH": 1, "P2-MED": 2, "P3-INFO": 3}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "informational": 0, "none": 0}
_VALID_ENRICH_FORMATS = (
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
)
_VALID_FAIL_ON = ("none", "kev", "critical", "high", "medium", "low")

_PURL_ECOSYSTEM_MAP: Dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "go": "Go",
    "maven": "Maven",
    "cargo": "crates.io",
    "crates": "crates.io",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
    "deb": "Debian",
    "apk": "Alpine",
    "alpine": "Alpine",
}


def _norm_severity(raw: Optional[str]) -> str:
    s = (raw or "").strip().lower()
    if s in ("critical", "crit", "p0", "p1"):
        return "critical"
    if s in ("high", "error", "p2"):
        return "high"
    if s in ("medium", "med", "moderate", "warning", "warn", "p3"):
        return "medium"
    if s in ("low", "note", "p4"):
        return "low"
    if s in ("info", "informational", "information", "p5"):
        return "info"
    return "info"


def _escape_md_inline(text: Any, max_len: int = 320) -> str:
    """Escape Markdown link, image, formatting, and HTML control chars from untrusted scanner fields."""
    s = str(text if text is not None else "")
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", s)
    s = re.sub(r"[\r\n\t]+", " ", s).strip()[:max_len]
    for ch in ("\\", "[", "]", "(", ")", "!", "`", "*", "_", "<", ">", "|"):
        s = s.replace(ch, f"\\{ch}")
    return s


def _escape_md_code(text: Any, max_len: int = 240) -> str:
    """Sanitize untrusted text for inclusion inside an inline backtick code span."""
    s = str(text if text is not None else "")
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s).strip()[:max_len]
    return s.replace("`", "'")


def _sanitize_fenced_line(text: Any, max_len: int = 400) -> str:
    s = str(text if text is not None else "")
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", s).strip()[:max_len]
    return s.replace("```", "'''")


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def escape_csv_formula(value: Any) -> str:
    """Neutralize spreadsheet formula-injection prefixes (`=`, `+`, `-`, `@`, leading tab/CR) in CSV cells."""
    s = str(value if value is not None else "")
    stripped = s.lstrip(" ")
    if stripped and stripped[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def render_findings_csv(findings: Sequence[Dict[str, Any]]) -> str:
    """Render enriched or diff findings to formula-safe CSV."""
    buf = io.StringIO()
    cols = [
        "priority",
        "diff_status",
        "effective_severity",
        "title",
        "target",
        "rule_id",
        "fingerprint",
        "kev_active",
        "max_epss_percent",
        "max_cvss",
        "cves",
        "cwes",
        "reason",
    ]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for f in findings:
        row = [
            escape_csv_formula(f.get("priority") or ""),
            escape_csv_formula(f.get("diff_status") or ""),
            escape_csv_formula(f.get("effective_severity") or f.get("severity") or ""),
            escape_csv_formula(f.get("title") or ""),
            escape_csv_formula(f.get("target") or ""),
            escape_csv_formula(f.get("rule_id") or ""),
            escape_csv_formula(f.get("fingerprint") or ""),
            "true" if f.get("kev_active") else "false",
            "" if f.get("max_epss_percent") is None else str(f.get("max_epss_percent")),
            "" if f.get("max_cvss") is None else str(f.get("max_cvss")),
            escape_csv_formula(",".join(str(x) for x in (f.get("cves") or []))),
            escape_csv_formula(",".join(str(x) for x in (f.get("cwes") or []))),
            escape_csv_formula(f.get("reason") or ""),
        ]
        writer.writerow(row)
    return buf.getvalue()


class _YamlSecurityError(ValueError):
    """Raised when a YAML payload violates alias, depth, or node-count DoS caps."""


class _NoAliasSafeLoader(yaml.SafeLoader):
    """Hardened PyYAML SafeLoader forbidding alias/anchor expansion (Billion Laughs defense)."""

    _MAX_DEPTH = 16
    _MAX_NODES = 25_000

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._node_count = 0
        self._depth = 0

    def compose_alias_node(self, anchor: Any) -> Any:
        raise _YamlSecurityError("Rejected YAML payload containing alias reference (Billion Laughs protection).")

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise _YamlSecurityError("Rejected YAML payload containing alias reference (Billion Laughs protection).")
        self._node_count += 1
        if self._node_count > self._MAX_NODES:
            raise _YamlSecurityError(
                f"Rejected YAML payload exceeding maximum node count ({self._MAX_NODES:,})."
            )
        self._depth += 1
        if self._depth > self._MAX_DEPTH:
            raise _YamlSecurityError(
                f"Rejected YAML payload exceeding maximum nesting depth ({self._MAX_DEPTH})."
            )
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def safe_load_yaml_no_aliases(text: str) -> Any:
    """Strictly parse YAML without aliases/anchors, enforcing max depth <= 16 and max nodes <= 25,000."""
    loader = _NoAliasSafeLoader(text)
    try:
        return loader.get_single_data()
    except _YamlSecurityError:
        raise
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML payload: {exc}") from exc
    finally:
        loader.dispose()


def _quartiles(values: Sequence[float]) -> Dict[str, int]:
    nums = sorted(float(v) for v in values if v and v > 0)
    if not nums:
        return {"min": 0, "p25": 0, "median": 0, "p75": 0, "max": 0}
    n = len(nums)

    def _at(pct: float) -> int:
        idx = min(n - 1, max(0, int(round((n - 1) * pct))))
        return int(round(nums[idx]))

    return {
        "min": int(round(nums[0])),
        "p25": _at(0.25),
        "median": _at(0.50),
        "p75": _at(0.75),
        "max": int(round(nums[-1])),
    }


def _safe_parse_xml(raw_bytes: bytes) -> Any:
    """Strictly parse XML via defusedxml while rejecting DOCTYPE, ENTITY, and external refs (XXE defense)."""
    if _DTD_OR_ENTITY_RE.search(raw_bytes):
        raise ValueError("Rejected XML payload containing DOCTYPE or ENTITY declaration (XXE protection).")
    try:
        return DefusedET.fromstring(
            raw_bytes,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as exc:
        raise ValueError(f"Rejected unsafe XML payload (XXE protection): {exc}") from exc
    except DefusedET.ParseError as exc:
        raise ValueError(f"Invalid XML payload: {exc}") from exc


def _extract_ids(text: str) -> Tuple[List[str], List[str]]:
    cves = list(dict.fromkeys(m.upper() for m in _CVE_RE.findall(text or "")))
    cwes = list(dict.fromkeys(m.upper() for m in _CWE_RE.findall(text or "")))
    return cves, cwes


def _dedupe_str(items: Sequence[str], max_items: int = 12) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in items:
        s = (item or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_items:
                break
    return out


def _parse_purl(raw: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Parse a Package URL (`pkg:pypi/requests@2.31.0`) into `(ecosystem, package, version)`."""
    m = _PURL_RE.match((raw or "").strip())
    if not m:
        return None, None, None
    eco_raw = m.group(1).lower()
    eco = _PURL_ECOSYSTEM_MAP.get(eco_raw, eco_raw)
    pkg = urllib.parse.unquote(m.group(2)).strip()
    ver = urllib.parse.unquote(m.group(3)).strip() if m.group(3) else None
    return eco, pkg or None, ver


def _lookup_osv_advisories(
    db: Any,
    *,
    package: str,
    version: Optional[str] = None,
    ecosystem: Optional[str] = None,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Query `osv_advisories` when populated, delegating to `cves.match_osv_advisories` if available."""
    if not package:
        return []
    match_fn = getattr(cve_mod, "match_osv_advisories", None)
    if callable(match_fn):
        try:
            res = match_fn(db, package, version, ecosystem=ecosystem, limit=limit)
            return list(res or [])
        except Exception:
            return []

    # Direct fallback if `osv_advisories` table exists
    try:
        tbl = db.fetchone(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='osv_advisories' LIMIT 1"
        )
        if not tbl:
            return []
        if ecosystem:
            rows = db.fetchall(
                "SELECT id, ecosystem, package, aliases_json, summary, severity, cvss, affected_ranges, fixed_versions "
                "FROM osv_advisories WHERE lower(ecosystem) = lower(?) AND lower(package) = lower(?) LIMIT ?",
                (ecosystem, package, limit * 3),
            )
        else:
            rows = db.fetchall(
                "SELECT id, ecosystem, package, aliases_json, summary, severity, cvss, affected_ranges, fixed_versions "
                "FROM osv_advisories WHERE lower(package) = lower(?) LIMIT ?",
                (package, limit * 3),
            )
    except Exception:
        return []

    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        if version:
            affected_raw = d.get("affected_ranges") or ""
            try:
                parsed_aff = json.loads(affected_raw) if isinstance(affected_raw, str) else affected_raw
            except Exception:
                parsed_aff = []

            exact_versions: List[str] = []
            range_list: List[Any] = []
            if isinstance(parsed_aff, dict):
                raw_vers = parsed_aff.get("versions") or []
                if isinstance(raw_vers, list):
                    exact_versions = [str(v).strip() for v in raw_vers if str(v).strip()]
                raw_rngs = parsed_aff.get("ranges") or []
                if isinstance(raw_rngs, list):
                    range_list = raw_rngs
            elif isinstance(parsed_aff, list):
                range_list = parsed_aff

            if exact_versions or range_list:
                matched_range = str(version).strip() in exact_versions
                if not matched_range:
                    for rng in range_list:
                        if not isinstance(rng, dict):
                            continue
                        # Support both canonical OSV `{"type":"SEMVER","events":[...]}` and flat dicts
                        if isinstance(rng.get("events"), list):
                            cur_intro: Optional[str] = None
                            for ev in rng["events"]:
                                if not isinstance(ev, dict):
                                    continue
                                if "introduced" in ev:
                                    cur_intro = str(ev["introduced"] or "0")
                                elif "fixed" in ev and cur_intro is not None:
                                    ge_i = (cur_intro == "0") or (cve_mod.compare_versions(version, cur_intro) >= 0)
                                    if ge_i and cve_mod.compare_versions(version, str(ev["fixed"])) < 0:
                                        matched_range = True
                                        break
                                    cur_intro = None
                                elif "last_affected" in ev and cur_intro is not None:
                                    ge_i = (cur_intro == "0") or (cve_mod.compare_versions(version, cur_intro) >= 0)
                                    if ge_i and cve_mod.compare_versions(version, str(ev["last_affected"])) <= 0:
                                        matched_range = True
                                        break
                                    cur_intro = None
                            if not matched_range and cur_intro is not None:
                                if cur_intro == "0" or cve_mod.compare_versions(version, cur_intro) >= 0:
                                    matched_range = True
                            if matched_range:
                                break
                            continue
                        intro = str(rng.get("introduced") or "0")
                        fixed = rng.get("fixed")
                        last_aff = rng.get("last_affected")
                        ge_intro = (intro == "0") or (cve_mod.compare_versions(version, intro) >= 0)
                        if fixed:
                            if ge_intro and cve_mod.compare_versions(version, str(fixed)) < 0:
                                matched_range = True
                                break
                        elif last_aff:
                            if ge_intro and cve_mod.compare_versions(version, str(last_aff)) <= 0:
                                matched_range = True
                                break
                        elif ge_intro:
                            matched_range = True
                            break
                if not matched_range:
                    continue
        try:
            aliases = json.loads(d.get("aliases_json") or "[]")
            if not isinstance(aliases, list):
                aliases = []
        except Exception:
            aliases = []
        out.append({
            "id": d["id"],
            "ecosystem": d.get("ecosystem"),
            "package": d.get("package"),
            "aliases": aliases,
            "summary": d.get("summary"),
            "severity": d.get("severity"),
            "cvss": d.get("cvss"),
            "fixed_versions": d.get("fixed_versions"),
        })
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# 1. Target Attack Dossier (`hunt_target`)
# ---------------------------------------------------------------------------


def hunt_target(
    rt: "ToolRuntime",
    target: str,
    *,
    focus: Optional[str] = None,
    tech: Optional[Sequence[str]] = None,
    limit: int = 8,
) -> Dict[str, Any]:
    """Build a complete offline Target Attack Dossier unifying all local Boresight intelligence."""
    from .tools import ToolError

    t0 = time.perf_counter()
    clean_target = (target or "").replace("\x00", "").strip()
    if not clean_target:
        raise ToolError('target is required, e.g. "Shopify", "GitLab", or "acme.com".')
    if len(clean_target) > 200:
        raise ToolError("target exceeds maximum length of 200 characters.")

    clean_focus = (focus or "").replace("\x00", "").strip()[:240] or None
    lim = min(max(int(limit or 8), 1), 20)
    tech_list: List[str] = []
    if tech:
        for item in tech:
            s = str(item or "").replace("\x00", "").strip()
            if s and s not in tech_list:
                tech_list.append(s[:120])
            if len(tech_list) >= 15:
                break

    # 1) Program history + payout quartiles
    prog_history: Optional[Dict[str, Any]] = None
    matched_program: Optional[str] = None
    payout_quartiles = {"min": 0, "p25": 0, "median": 0, "p75": 0, "max": 0}
    try:
        ph_out = rt.execute(
            "boresight_get_program_history",
            {"program": clean_target, "limit": lim},
            caller="workflow",
            record_audit=False,
        )
        prog_history = ph_out["data"]
        matched_program = prog_history.get("program")
        if matched_program:
            b_rows = rt.db.fetchall(
                "SELECT bounty FROM reports WHERE COALESCE(program_name, program) = ? AND bounty > 0",
                (matched_program,),
            )
            payout_quartiles = _quartiles([float(r["bounty"]) for r in b_rows])
    except ToolError:
        prog_history = None

    # 2) Chaos attack surface + high-value host extraction
    attack_surface: Optional[Dict[str, Any]] = None
    high_value_hosts: List[str] = []
    surf_query = matched_program or clean_target
    try:
        as_out = rt.execute(
            "boresight_get_attack_surface",
            {"program": surf_query, "limit": 120},
            caller="workflow",
            record_audit=False,
        )
        attack_surface = as_out["data"]
        hosts = attack_surface.get("hosts") or []
        high_value_hosts = [h for h in hosts if _HIGH_VALUE_HOST_RE.search(h)][:25]
        if not high_value_hosts:
            high_value_hosts = hosts[:15]
        attack_surface["high_value_hosts"] = high_value_hosts
    except ToolError:
        attack_surface = None

    # 3) Stack CVEs + Nuclei confirmation commands
    cve_inputs = list(tech_list)
    if not cve_inputs:
        cve_inputs = [clean_target]
    stack_cves: List[Dict[str, Any]] = []
    nuclei_commands: List[str] = []
    kev_count = 0
    if cve_inputs:
        try:
            fc_out = rt.execute(
                "boresight_find_cves",
                {"technologies": cve_inputs, "limit": min(lim, 12)},
                caller="workflow",
                record_audit=False,
            )
            for grp in fc_out["data"].get("results", []):
                c_list = grp.get("cves") or []
                if not c_list:
                    continue
                stack_cves.append({"technology": grp.get("technology"), "cves": c_list})
                for c in c_list:
                    if c.get("exploited_in_the_wild") or c.get("in_cisa_kev"):
                        kev_count += 1
                    cmd = c.get("run") or c.get("nuclei_command")
                    if cmd and cmd not in nuclei_commands:
                        nuclei_commands.append(cmd)
        except ToolError:
            pass

    # 4) Feature / Focus test plan
    test_plan: Optional[Dict[str, Any]] = None
    if clean_focus:
        try:
            pt_args: Dict[str, Any] = {"feature": clean_focus, "limit": min(lim, 8)}
            if matched_program:
                pt_args["program"] = matched_program
            test_plan = rt.execute(
                "boresight_plan_tests",
                pt_args,
                caller="workflow",
                record_audit=False,
            )["data"]
        except ToolError:
            test_plan = None

    # 5) Determine priority topics for playbooks, bypasses, and cross-framework intel
    priority_topics: List[str] = []
    if clean_focus:
        c_focus = class_of(clean_focus)
        if c_focus.id != "OTHER":
            priority_topics.append(c_focus.name)
    if test_plan:
        for cls in test_plan.get("classes", [])[:2]:
            nm = cls.get("vuln_class")
            if nm and nm not in priority_topics:
                priority_topics.append(nm)
    if prog_history:
        for nm in prog_history.get("more_than_usual", [])[:2]:
            if nm and nm not in priority_topics:
                priority_topics.append(nm)
        for cls in prog_history.get("by_class", [])[:3]:
            nm = cls.get("vuln_class")
            if nm and nm != "Other weaknesses" and nm not in priority_topics:
                priority_topics.append(nm)
    if not priority_topics:
        priority_topics = ["Server-Side Request Forgery", "Access Control"]
    priority_topics = priority_topics[:3]

    # 6) Top H1 testing playbooks (repro-scored write-up excerpts)
    playbooks: List[Dict[str, Any]] = []
    playbook_reports_count = 0
    for topic_name in priority_topics[:2]:
        pb_args: Dict[str, Any] = {"topic": topic_name, "limit": min(4, lim), "excerpt_chars": 900}
        if matched_program:
            pb_args["program"] = matched_program
        try:
            pb = rt.execute(
                "boresight_get_testing_playbook",
                pb_args,
                caller="workflow",
                record_audit=False,
            )["data"]
            if not pb.get("examples") and matched_program:
                pb_args.pop("program", None)
                pb = rt.execute(
                    "boresight_get_testing_playbook",
                    pb_args,
                    caller="workflow",
                    record_audit=False,
                )["data"]
            playbooks.append(pb)
            playbook_reports_count += len(pb.get("examples") or [])
        except ToolError:
            continue

    # 7) Relevant protection bypasses
    bypasses: List[Dict[str, Any]] = []
    bp_topic = priority_topics[0] if priority_topics else None
    try:
        bp_args: Dict[str, Any] = {"limit": min(5, lim), "excerpt_chars": 500}
        if bp_topic:
            bp_args["topic"] = bp_topic
        if matched_program:
            bp_args["program"] = matched_program
        if clean_focus:
            bp_args["blocked_by"] = clean_focus
        bp = rt.execute("boresight_find_bypasses", bp_args, caller="workflow", record_audit=False)["data"]
        bypasses = bp.get("results") or []
        if not bypasses and matched_program:
            bp_args.pop("program", None)
            bp = rt.execute("boresight_find_bypasses", bp_args, caller="workflow", record_audit=False)["data"]
            bypasses = bp.get("results") or []
    except ToolError:
        bypasses = []

    # 8) Cross-framework playbooks (MITRE ATT&CK, OWASP WSTG, OWASP CheatSheets, SigmaHQ, Payloads)
    framework_query = " ".join(
        p for p in [clean_focus or "", " ".join(priority_topics[:2]), " ".join(tech_list[:2])] if p
    ).strip() or clean_target

    def _lateral(src: str, k: int = 3) -> List[Dict[str, Any]]:
        try:
            res = rt.search_engine.hybrid_search(
                framework_query, scope="techniques", source=src, mode="hybrid", limit=k
            )
            return [
                {
                    "id": x.get("id"),
                    "source": x.get("source"),
                    "topic": x.get("topic"),
                    "title": x.get("title"),
                    "snippet": (x.get("snippet") or "")[:320],
                    "url": x.get("url"),
                }
                for x in res.get("results", [])
            ]
        except Exception:
            return []

    frameworks = {
        "mitre_attack": _lateral("MITRE-ATTACK", 3),
        "owasp_wstg": _lateral("OWASP-WSTG", 3),
        "owasp_cheatsheets": _lateral("OWASP-CheatSheets", 3),
        "sigmahq": _lateral("SigmaHQ", 3),
        "payloads": _lateral("PayloadsAllTheThings", 3) or _lateral("HackTricks", 3),
    }
    framework_refs = sum(len(v) for v in frameworks.values())
    total_stack_cves = sum(len(g["cves"]) for g in stack_cves)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    summary = {
        "target": clean_target,
        "matched_program": matched_program,
        "total_reports": int(prog_history["total_reports"]) if prog_history else 0,
        "bounties_usd": int(prog_history["bounties_usd"]) if prog_history else 0,
        "payout_quartiles_usd": payout_quartiles,
        "known_subdomains": int(attack_surface["total_subdomains"]) if attack_surface else 0,
        "high_value_hosts_count": len(high_value_hosts),
        "stack_cves": total_stack_cves,
        "kev_cves": kev_count,
        "nuclei_ready": len(nuclei_commands),
        "priority_topics": priority_topics,
        "playbook_reports": playbook_reports_count,
        "bypasses_found": len(bypasses),
        "framework_refs": framework_refs,
        "elapsed_ms": elapsed_ms,
    }

    dossier_md = _render_hunt_markdown(
        target=clean_target,
        focus=clean_focus,
        tech=tech_list,
        summary=summary,
        prog_history=prog_history,
        attack_surface=attack_surface,
        stack_cves=stack_cves,
        nuclei_commands=nuclei_commands,
        test_plan=test_plan,
        playbooks=playbooks,
        bypasses=bypasses,
        frameworks=frameworks,
    )

    return {
        "target": clean_target,
        "matched_program": matched_program,
        "focus": clean_focus,
        "technologies": tech_list,
        "summary": summary,
        "program_history": prog_history,
        "attack_surface": attack_surface,
        "stack_cves": stack_cves,
        "nuclei_commands": nuclei_commands,
        "test_plan": test_plan,
        "playbooks": playbooks,
        "bypasses": bypasses,
        "frameworks": frameworks,
        "dossier_md": dossier_md,
    }


def _render_hunt_markdown(
    *,
    target: str,
    focus: Optional[str],
    tech: Sequence[str],
    summary: Dict[str, Any],
    prog_history: Optional[Dict[str, Any]],
    attack_surface: Optional[Dict[str, Any]],
    stack_cves: Sequence[Dict[str, Any]],
    nuclei_commands: Sequence[str],
    test_plan: Optional[Dict[str, Any]],
    playbooks: Sequence[Dict[str, Any]],
    bypasses: Sequence[Dict[str, Any]],
    frameworks: Dict[str, List[Dict[str, Any]]],
) -> str:
    q = summary["payout_quartiles_usd"]
    hdr_name = _escape_md_inline(summary["matched_program"] or target, 160)
    lines: List[str] = [
        f"# Target Attack Dossier: {hdr_name}",
        "",
        f"> Generated 100% offline by {APP_NAME} v{__version__} in {summary['elapsed_ms']} ms. "
        "Confirm every host and test against authorized program scope before testing.",
        "",
        "## Executive Snapshot",
        f"- **Target**: `{_escape_md_code(target, 160)}`"
        + (
            f" (matched HackerOne program: **{_escape_md_inline(summary['matched_program'], 120)}**)"
            if summary["matched_program"]
            else " (no exact HackerOne program history)"
        ),
        f"- **Focus**: `{_escape_md_code(focus, 200)}`" if focus else "- **Focus**: Full program baseline",
        (
            "- **Technologies**: " + ", ".join(f"`{_escape_md_code(t, 80)}`" for t in tech)
            if tech
            else "- **Technologies**: Auto-probed from target name"
        ),
        f"- **Disclosed Reports**: {summary['total_reports']:,} | **Recorded Bounties**: ${summary['bounties_usd']:,}",
    ]
    if q["max"] > 0:
        lines.append(
            f"- **Payout Quartiles**: min ${q['min']:,} | p25 ${q['p25']:,} | median ${q['median']:,} | p75 ${q['p75']:,} | max ${q['max']:,}"
        )
    lines.append(
        f"- **Known Attack Surface**: {summary['known_subdomains']:,} Chaos subdomains | "
        f"**Stack CVEs**: {summary['stack_cves']} ({summary['kev_cves']} CISA KEV, {summary['nuclei_ready']} Nuclei-ready)"
    )
    lines.append(
        "- **Priority Vulnerability Classes**: "
        + ", ".join(_escape_md_inline(t, 80) for t in summary["priority_topics"])
    )

    if prog_history:
        lines.append("\n## Program Intelligence & Signal Calibration")
        top_cls = ", ".join(
            f"{_escape_md_inline(c['vuln_class'], 60)} ({c['reports']})"
            for c in prog_history.get("by_class", [])[:6]
        )
        if top_cls:
            lines.append(f"- **Top Disclosed Classes**: {top_cls}")
        if prog_history.get("more_than_usual"):
            lines.append(
                "- **Over-Represented Here**: "
                + ", ".join(_escape_md_inline(x, 60) for x in prog_history["more_than_usual"])
            )
        if prog_history.get("rarely_disclosed_here"):
            lines.append(
                "- **Rarely Disclosed Here (well defended or under-tested)**: "
                + ", ".join(_escape_md_inline(x, 60) for x in prog_history["rarely_disclosed_here"])
            )
        if prog_history.get("often_rejected"):
            rej = ", ".join(
                f"{_escape_md_inline(x['vuln_class'], 60)} ({x['informative_or_na']}/{x['of']})"
                for x in prog_history["often_rejected"]
            )
            lines.append(f"- **High Informative / N/A Rejection Risk**: {rej}")
        paid = prog_history.get("best_paid") or []
        if paid:
            lines.append("\n### Highest-Paid Precedents")
            for r in paid[:5]:
                b_str = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "undisclosed"
                lines.append(
                    f"- **#{r['id']}** {_escape_md_inline(r['title'], 140)} "
                    f"({_escape_md_inline(r.get('vuln_class'), 50)}, {r.get('severity') or 'n/a'}, {b_str})"
                )

    if attack_surface:
        lines.append("\n## Chaos Attack Surface (Verify Scope First)")
        roots = attack_surface.get("root_domains") or []
        if roots:
            lines.append(
                "- **Root Domains**: "
                + ", ".join(f"`{_escape_md_code(r['domain'], 120)}` ({r['subdomains']:,})" for r in roots[:8])
            )
        hv = attack_surface.get("high_value_hosts") or []
        if hv:
            lines.append("- **High-Value Candidate Hosts**:")
            for h in hv[:15]:
                lines.append(f"  - `{_escape_md_code(h, 160)}`")

    if stack_cves:
        lines.append("\n## Stack CVEs & Nuclei Confirmation Checks")
        for grp in stack_cves:
            lines.append(f"\n### Stack: `{_escape_md_code(grp['technology'], 100)}`")
            for c in grp["cves"][:6]:
                is_kev = c.get("exploited_in_the_wild") or c.get("in_cisa_kev")
                epss_v = (
                    c.get("exploit_likelihood_percent")
                    if c.get("exploit_likelihood_percent") is not None
                    else c.get("epss_percent")
                )
                kev_tag = " **[CISA KEV]**" if is_kev else ""
                epss_tag = f" | EPSS {epss_v}%" if epss_v is not None else ""
                cvss_tag = f" | CVSS {c['cvss']}" if c.get("cvss") is not None else ""
                lines.append(
                    f"- **{_escape_md_inline(c['id'], 32)}**{kev_tag} "
                    f"({c.get('severity') or 'n/a'}{cvss_tag}{epss_tag}): {_escape_md_inline(c.get('name') or '', 180)}"
                )
        if nuclei_commands:
            lines.append("\n```bash")
            for cmd in nuclei_commands[:10]:
                lines.append(_sanitize_fenced_line(cmd))
            lines.append("```")

    if test_plan and test_plan.get("classes"):
        lines.append(f"\n## Feature Test Plan (`{_escape_md_code(focus, 160)}`)")
        for c in test_plan["classes"][:6]:
            n_rep = c.get("reports", c.get("matching_reports", 0))
            lift = c.get("vs_usual", c.get("lift", 1.0))
            lines.append(f"- **{_escape_md_inline(c['vuln_class'], 80)}**: {n_rep} matching reports (lift {lift}x)")

    if playbooks:
        lines.append("\n## Reproduction Playbooks & PoC Precedents")
        for pb in playbooks:
            lines.append(f"\n### {_escape_md_inline(pb['topic'], 100)} ({pb['total_reports']} disclosed reports)")
            for ex in (pb.get("examples") or [])[:3]:
                b_str = f", ${int(ex['bounty_usd']):,}" if ex.get("bounty_usd") else ""
                lines.append(
                    f"- **#{ex['id']}** {_escape_md_inline(ex['title'], 140)} "
                    f"({_escape_md_inline(ex.get('program') or '', 60)}{b_str})"
                )
                reqs = ex.get("requests_seen") or []
                if reqs:
                    lines.append(f"  - Requests: `{_escape_md_code(reqs[0], 180)}`")

    if bypasses:
        lines.append("\n## Relevant Protection Bypasses")
        for b in bypasses[:5]:
            got = ", ".join(_escape_md_inline(x, 40) for x in (b.get("got_past") or []))
            lines.append(
                f"- **#{b['id']}** {_escape_md_inline(b['title'], 140)} "
                f"({_escape_md_inline(b.get('program') or '', 60)}) - bypassed: {got}"
            )

    lines.append("\n## Cross-Framework Playbooks & Detection")
    for label, key in (
        ("MITRE ATT&CK", "mitre_attack"),
        ("OWASP WSTG", "owasp_wstg"),
        ("OWASP CheatSheets Remediation", "owasp_cheatsheets"),
        ("SigmaHQ Detection Rules", "sigmahq"),
        ("Payloads & Methodology", "payloads"),
    ):
        items = frameworks.get(key) or []
        if not items:
            continue
        lines.append(f"\n### {label}")
        for it in items[:3]:
            lines.append(
                f"- **{_escape_md_inline(it.get('title') or it.get('topic'), 120)}**: "
                f"{_escape_md_inline((it.get('snippet') or '').replace(chr(10), ' '), 180)}"
            )

    return "\n".join(lines).strip() + "\n"


# ---------------------------------------------------------------------------
# 2. Scanner, SBOM & Ecosystem Parsers (`enrich_findings`)
# ---------------------------------------------------------------------------


def _parse_nuclei(text: str) -> Tuple[List[Dict[str, Any]], int]:
    raw_items: List[Dict[str, Any]] = []
    stripped = text.strip()
    if not stripped:
        return [], 0
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if isinstance(arr, list):
            raw_items = [x for x in arr if isinstance(x, dict)]
    else:
        for line in stripped.splitlines():
            ln = line.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if isinstance(obj, dict):
                raw_items.append(obj)

    raw_total = len(raw_items)
    out: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_items[:_MAX_ENRICH_FINDINGS], 1):
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        tid = str(item.get("template-id") or item.get("templateID") or item.get("id") or f"nuclei-{idx}")
        name = str(info.get("name") or item.get("name") or tid)
        sev = _norm_severity(str(info.get("severity") or item.get("severity") or "info"))
        target = str(item.get("matched-at") or item.get("host") or item.get("url") or "")
        desc = str(info.get("description") or "")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]

        raw_cves = cls.get("cve-id") or []
        if isinstance(raw_cves, str):
            raw_cves = [raw_cves]
        raw_cwes = cls.get("cwe-id") or []
        if isinstance(raw_cwes, str):
            raw_cwes = [raw_cwes]
        blob = " ".join([
            tid,
            name,
            desc,
            " ".join(str(t) for t in tags),
            " ".join(str(x) for x in raw_cves),
            " ".join(str(x) for x in raw_cwes),
        ])
        cves, cwes = _extract_ids(blob)
        out.append({
            "index": idx,
            "source_format": "nuclei",
            "rule_id": tid,
            "title": name,
            "severity": sev,
            "target": target,
            "technology": None,
            "cves": cves,
            "cwes": cwes,
            "detail": desc[:400],
        })
    return out, raw_total


def _parse_burp_xml(root_or_bytes: Any) -> Tuple[List[Dict[str, Any]], int]:
    root = _safe_parse_xml(root_or_bytes) if isinstance(root_or_bytes, (bytes, bytearray)) else root_or_bytes
    issues = root.findall(".//issue")
    raw_total = len(issues)
    out: List[Dict[str, Any]] = []
    for idx, el in enumerate(issues[:_MAX_ENRICH_FINDINGS], 1):
        def _txt(tag: str, _el: Any = el) -> str:
            child = _el.find(tag)
            if child is None or child.text is None:
                return ""
            val = child.text.strip()
            if child.attrib.get("base64") == "true":
                try:
                    return base64.b64decode(val).decode("utf-8", errors="replace")
                except Exception:
                    return val
            return val

        name = _txt("name") or f"Burp Issue #{idx}"
        sev = _norm_severity(_txt("severity"))
        host = _txt("host")
        path = _txt("path") or _txt("location")
        target = f"{host}{path}" if host and path and not path.startswith("http") else (path or host)
        detail = re.sub(
            r"<[^>]+>",
            " ",
            f"{_txt('issueDetail')} {_txt('issueBackground')} {_txt('vulnerabilityClassifications')}",
        )
        detail = re.sub(r"\s+", " ", detail).strip()
        cves, cwes = _extract_ids(f"{name} {detail}")
        out.append({
            "index": idx,
            "source_format": "burp",
            "rule_id": _txt("type") or f"burp-{idx}",
            "title": name,
            "severity": sev,
            "target": target,
            "technology": None,
            "cves": cves,
            "cwes": cwes,
            "detail": detail[:400],
        })
    return out, raw_total


def _parse_nmap_xml(root_or_bytes: Any) -> Tuple[List[Dict[str, Any]], int]:
    root = _safe_parse_xml(root_or_bytes) if isinstance(root_or_bytes, (bytes, bytearray)) else root_or_bytes
    out: List[Dict[str, Any]] = []
    raw_total = 0
    for host_el in root.findall(".//host"):
        addr_el = host_el.find("address")
        host_addr = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"
        hn_el = host_el.find(".//hostname")
        host_label = hn_el.attrib.get("name", host_addr) if hn_el is not None else host_addr
        for port_el in host_el.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is not None and state_el.attrib.get("state") != "open":
                continue
            port_id = port_el.attrib.get("portid", "")
            proto = port_el.attrib.get("protocol", "tcp")
            svc = port_el.find("service")
            svc_name = svc.attrib.get("name", "") if svc is not None else ""
            product = svc.attrib.get("product", "") if svc is not None else ""
            version = svc.attrib.get("version", "") if svc is not None else ""
            extrainfo = svc.attrib.get("extrainfo", "") if svc is not None else ""
            cpes = [c.text.strip() for c in port_el.findall(".//cpe") if c.text and c.text.strip()]
            scripts_txt = " ".join(
                f"{s.attrib.get('id', '')} {s.attrib.get('output', '')}"
                for s in port_el.findall("script")
            )
            tech = " ".join(p for p in (product or svc_name, version) if p).strip()
            if not tech and not scripts_txt:
                continue
            raw_total += 1
            if len(out) >= _MAX_ENRICH_FINDINGS:
                continue
            cves, cwes = _extract_ids(f"{tech} {extrainfo} {' '.join(cpes)} {scripts_txt}")
            title = f"Open {proto}/{port_id} {tech or svc_name}".strip()
            sev = "high" if cves else "info"
            out.append({
                "index": raw_total,
                "source_format": "nmap",
                "rule_id": f"nmap-{proto}-{port_id}",
                "title": title,
                "severity": sev,
                "target": f"{host_label}:{port_id}/{proto}",
                "technology": tech or None,
                "cves": cves,
                "cwes": cwes,
                "detail": f"{extrainfo} {scripts_txt}".strip()[:400],
            })
    return out, raw_total


def _parse_sarif(obj: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    out: List[Dict[str, Any]] = []
    raw_total = 0
    for run in obj.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        rule_meta: Dict[str, Dict[str, Any]] = {}
        for r in driver.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rule_meta[str(r["id"])] = r
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            raw_total += 1
            if len(out) >= _MAX_ENRICH_FINDINGS:
                continue
            rid = str(res.get("ruleId") or f"sarif-{raw_total}")
            rm = rule_meta.get(rid, {})
            msg = (res.get("message") or {}).get("text") or ""
            short_desc = (rm.get("shortDescription") or {}).get("text") or ""
            title = short_desc or msg[:120] or rid
            props = rm.get("properties") if isinstance(rm.get("properties"), dict) else {}
            r_props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            sev_raw = (
                r_props.get("security-severity")
                or props.get("problem.severity")
                or res.get("level")
                or (rm.get("defaultConfiguration") or {}).get("level")
                or "medium"
            )
            sev = _norm_severity(str(sev_raw))
            try:
                num_sev = float(str(sev_raw))
                if num_sev >= 9.0:
                    sev = "critical"
                elif num_sev >= 7.0:
                    sev = "high"
                elif num_sev >= 4.0:
                    sev = "medium"
                elif num_sev > 0:
                    sev = "low"
            except ValueError:
                pass
            target = ""
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                pl = locs[0].get("physicalLocation") or {}
                uri = (pl.get("artifactLocation") or {}).get("uri") or ""
                line = (pl.get("region") or {}).get("startLine")
                target = f"{uri}:{line}" if uri and line else uri
            tags = props.get("tags") or []
            blob = " ".join([rid, title, msg, " ".join(str(t) for t in tags)])
            cves, cwes = _extract_ids(blob)
            out.append({
                "index": raw_total,
                "source_format": "sarif",
                "rule_id": rid,
                "title": title,
                "severity": sev,
                "target": target,
                "technology": None,
                "cves": cves,
                "cwes": cwes,
                "detail": msg[:400],
            })
    return out, raw_total


def _parse_sbom(obj: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    out: List[Dict[str, Any]] = []
    raw_total = 0
    # CycloneDX
    if str(obj.get("bomFormat") or "").lower() == "cyclonedx" or "components" in obj:
        vuln_by_ref: Dict[str, List[str]] = {}
        for v in obj.get("vulnerabilities") or []:
            if not isinstance(v, dict):
                continue
            vid = str(v.get("id") or "")
            for aff in v.get("affects") or []:
                ref = str((aff or {}).get("ref") or "")
                if ref and vid:
                    vuln_by_ref.setdefault(ref, []).append(vid)
        for comp in obj.get("components") or []:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "").strip()
            version = str(comp.get("version") or "").strip()
            if not name:
                continue
            raw_total += 1
            if len(out) >= _MAX_ENRICH_FINDINGS:
                continue
            bom_ref = str(comp.get("bom-ref") or comp.get("purl") or name)
            purl = str(comp.get("purl") or "")
            cpe = str(comp.get("cpe") or "")
            tech = f"{name} {version}".strip()
            linked_v = vuln_by_ref.get(bom_ref, [])
            cves, cwes = _extract_ids(" ".join([tech, purl, cpe, " ".join(linked_v)]))
            out.append({
                "index": raw_total,
                "source_format": "sbom",
                "rule_id": purl or bom_ref,
                "title": f"SBOM component: {tech}",
                "severity": "high" if cves else "info",
                "target": purl or cpe or tech,
                "technology": tech,
                "purl": purl or None,
                "cves": cves,
                "cwes": cwes,
                "detail": f"CycloneDX component {tech} ({purl or cpe})".strip()[:400],
            })
        return out, raw_total

    # SPDX JSON
    for pkg in obj.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("versionInfo") or "").strip()
        if not name:
            continue
        raw_total += 1
        if len(out) >= _MAX_ENRICH_FINDINGS:
            continue
        tech = f"{name} {version}".strip()
        ext_refs = [r for r in (pkg.get("externalRefs") or []) if isinstance(r, dict)]
        refs = " ".join(str(r.get("referenceLocator") or "") for r in ext_refs)
        purl = next(
            (
                str(r.get("referenceLocator") or "")
                for r in ext_refs
                if str(r.get("referenceType") or "").lower() == "purl"
                or str(r.get("referenceLocator") or "").startswith("pkg:")
            ),
            "",
        )
        cves, cwes = _extract_ids(f"{tech} {refs}")
        out.append({
            "index": raw_total,
            "source_format": "sbom",
            "rule_id": str(pkg.get("SPDXID") or f"spdx-{raw_total}"),
            "title": f"SBOM package: {tech}",
            "severity": "high" if cves else "info",
            "target": purl or (refs.split()[0] if refs.strip() else tech),
            "technology": tech,
            "purl": purl or None,
            "cves": cves,
            "cwes": cwes,
            "detail": f"SPDX package {tech} {refs}".strip()[:400],
        })
    return out, raw_total


def _parse_ebpf_sentinel(obj: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Reverse-ingest `xonoxitron/ebpf-sentinel` runtime alerts or detection-bundle YAML/JSON."""
    out: List[Dict[str, Any]] = []
    raw_total = 0

    def _add_finding(
        rule_id: str,
        title: str,
        sev: str,
        target: str,
        detail: str,
        extra_blob: str = "",
    ) -> None:
        nonlocal raw_total
        raw_total += 1
        if len(out) >= _MAX_ENRICH_FINDINGS:
            return
        cves, cwes = _extract_ids(f"{rule_id} {title} {detail} {extra_blob}")
        out.append({
            "index": raw_total,
            "source_format": "ebpf-sentinel",
            "rule_id": rule_id,
            "title": title,
            "severity": _norm_severity(sev),
            "target": target,
            "technology": None,
            "cves": cves,
            "cwes": cwes,
            "detail": detail[:400],
        })

    if isinstance(obj, list):
        for i, ev in enumerate(obj, 1):
            if not isinstance(ev, dict):
                continue
            rid = str(ev.get("rule_id") or ev.get("hook") or ev.get("technique_id") or f"ebpf-{i}")
            title = str(ev.get("title") or ev.get("alert") or ev.get("watch") or ev.get("event") or rid)
            sev = str(ev.get("severity") or "high")
            tgt = str(ev.get("process") or ev.get("binary") or ev.get("target") or ev.get("dst_ip") or ev.get("hook") or "")
            desc = str(ev.get("description") or ev.get("detail") or ev.get("cmdline") or "")
            extra = " ".join(
                str(ev.get(k) or "") for k in ("cve_id", "cwe_id", "technique_id", "mitre_attack")
            )
            _add_finding(rid, title, sev, tgt, desc, extra)
        return out, raw_total

    if not isinstance(obj, dict):
        return [], 0

    # Runtime alerts / events array
    alerts = obj.get("alerts") or obj.get("events") or obj.get("detections")
    if isinstance(alerts, list) and alerts:
        for i, ev in enumerate(alerts, 1):
            if not isinstance(ev, dict):
                continue
            rid = str(ev.get("rule_id") or ev.get("hook") or ev.get("technique_id") or f"ebpf-{i}")
            title = str(ev.get("title") or ev.get("alert") or ev.get("watch") or ev.get("rule") or rid)
            sev = str(ev.get("severity") or "high")
            tgt = str(ev.get("process") or ev.get("binary") or ev.get("target") or ev.get("dst_ip") or ev.get("hook") or "")
            desc = str(ev.get("description") or ev.get("detail") or ev.get("cmdline") or "")
            extra = " ".join(
                str(ev.get(k) or "") for k in ("cve_id", "cwe_id", "technique_id", "mitre_attack")
            )
            _add_finding(rid, title, sev, tgt, desc, extra)

    # Detection bundle format (`xonoxitron.ebpf-sentinel.detection-bundle.v1`)
    scenario = str(obj.get("scenario") or "")
    vuln_cls = str(obj.get("vuln_class") or "")
    for i, ks in enumerate(obj.get("kernel_sensors") or [], 1):
        if not isinstance(ks, dict):
            continue
        hook = str(ks.get("hook") or f"sensor-{i}")
        watch = str(ks.get("watch") or hook)
        desc = str(ks.get("description") or scenario)
        _add_finding(
            hook,
            f"eBPF sensor [{watch}]: {scenario or vuln_cls or hook}",
            str(ks.get("severity") or "high"),
            hook,
            desc,
            vuln_cls,
        )
    for i, tech in enumerate(obj.get("mitre_attack_techniques") or [], 1):
        if not isinstance(tech, dict):
            continue
        tid = str(tech.get("technique_id") or f"attack-{i}")
        title = str(tech.get("title") or tid)
        _add_finding(
            tid,
            f"{tid} {title}".strip(),
            str(tech.get("severity") or "medium"),
            str(tech.get("reference") or tid),
            scenario or title,
            vuln_cls,
        )
    return out, raw_total


def _parse_metamorph(obj: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    """Reverse-ingest `xonoxitron/metamorph` prior-art & KEV variant bundles."""
    out: List[Dict[str, Any]] = []
    raw_total = 0
    scenario = str(obj.get("scenario") or "")
    vuln_cls = str(obj.get("vuln_class") or "")

    def _add(
        rule_id: str,
        title: str,
        sev: str,
        target: str,
        tech: Optional[str],
        detail: str,
        extra_blob: str = "",
    ) -> None:
        nonlocal raw_total
        raw_total += 1
        if len(out) >= _MAX_ENRICH_FINDINGS:
            return
        cves, cwes = _extract_ids(f"{rule_id} {title} {detail} {extra_blob}")
        out.append({
            "index": raw_total,
            "source_format": "metamorph",
            "rule_id": rule_id,
            "title": title,
            "severity": _norm_severity(sev),
            "target": target,
            "technology": tech,
            "cves": cves,
            "cwes": cwes,
            "detail": detail[:400],
        })

    # KEV/CVE variants
    for i, v in enumerate(obj.get("kev_and_cve_variants") or obj.get("variants") or [], 1):
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cve_id") or v.get("id") or f"metamorph-var-{i}")
        tech = str(v.get("technology") or v.get("product") or "").strip() or None
        name = str(v.get("name") or v.get("title") or cid)
        sev = str(v.get("severity") or ("critical" if v.get("kev") else "high"))
        tgt = str(v.get("target") or tech or cid)
        detail = str(v.get("description") or v.get("mutation") or scenario or name)
        _add(cid, name, sev, tgt, tech, detail, f"{cid} {vuln_cls}")

    # Direct metamorph findings / mutated payloads
    for i, f in enumerate(obj.get("findings") or [], 1):
        if not isinstance(f, dict):
            continue
        rid = str(f.get("id") or f.get("rule_id") or f"metamorph-{i}")
        title = str(f.get("title") or f.get("name") or rid)
        sev = str(f.get("severity") or "medium")
        tgt = str(f.get("target") or f.get("url") or f.get("endpoint") or "")
        tech = str(f.get("technology") or "").strip() or None
        detail = str(f.get("detail") or f.get("payload") or f.get("description") or scenario)
        _add(rid, title, sev, tgt, tech, detail, f"{vuln_cls} {f.get('cve_id') or ''} {f.get('cwe_id') or ''}")

    # Fallback: if only prior_art_reports or defense_bypass_precedents exist
    if raw_total == 0:
        for i, bp in enumerate(obj.get("defense_bypass_precedents") or [], 1):
            if not isinstance(bp, dict):
                continue
            rid = f"metamorph-bypass-{bp.get('report_id') or i}"
            title = str(bp.get("title") or rid)
            got_past = ", ".join(str(x) for x in (bp.get("got_past") or []))
            _add(rid, title, "medium", str(bp.get("program") or ""), None, f"Bypass: {got_past} {scenario}", vuln_cls)

    return out, raw_total


def _parse_bulkhead(obj: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Reverse-ingest `xonoxitron/bulkhead` RamKevReport, ObservedEdgeV1, or OcsfSecurityFinding payloads."""
    out: List[Dict[str, Any]] = []
    raw_total = 0

    def _add(
        rule_id: str,
        title: str,
        sev: str,
        target: str,
        detail: str,
        *,
        technology: Optional[str] = None,
        purl: Optional[str] = None,
        kev_hint: bool = False,
        extra_blob: str = "",
    ) -> None:
        nonlocal raw_total
        raw_total += 1
        if len(out) >= _MAX_ENRICH_FINDINGS:
            return
        cves, cwes = _extract_ids(f"{rule_id} {title} {detail} {extra_blob}")
        rec: Dict[str, Any] = {
            "index": raw_total,
            "source_format": "bulkhead",
            "rule_id": rule_id,
            "title": title,
            "severity": _norm_severity(sev),
            "target": target,
            "technology": technology,
            "cves": cves,
            "cwes": cwes,
            "detail": detail[:400],
        }
        if purl:
            rec["purl"] = purl
        if kev_hint:
            rec["kev_hint"] = True
        out.append(rec)

    def _ocsf_sev(severity_id: Any) -> str:
        try:
            sid = int(severity_id)
        except (TypeError, ValueError):
            return "medium"
        if sid >= 5:
            return "critical"
        if sid == 4:
            return "high"
        if sid == 3:
            return "medium"
        if sid == 2:
            return "low"
        return "info"

    def _handle_ram_kev_item(item: Dict[str, Any], idx: int) -> None:
        status = str(item.get("status") or "REACHABLE_IN_RAM").upper()
        cid = str(item.get("cve_id") or "").upper()
        purl = str(item.get("purl") or "").strip() or None
        kev_flag = bool(item.get("kev_catalog_entry"))
        paths = [str(p) for p in (item.get("matched_elf_paths") or []) if str(p).strip()]
        syms = [str(s) for s in (item.get("imported_vulnerable_symbols") or []) if str(s).strip()]
        detail = str(item.get("detail") or "").strip()
        if not detail:
            detail = f"BULKHEAD RAM-KEV status={status}"
            if syms:
                detail += f" imported_symbols={','.join(syms[:6])}"
        if status == "REACHABLE_IN_RAM":
            sev = "critical" if kev_flag else "high"
        elif status == "UNTRUSTED_ELF_BUILD_ID":
            sev = "high"
        elif status == "LOADED_SYMBOL_UNUSED":
            sev = "medium"
        else:
            sev = "low"
        tech: Optional[str] = None
        if purl:
            _, pkg, ver = _parse_purl(purl)
            if pkg:
                tech = f"{pkg} {ver}".strip() if ver else pkg
        rule_id = cid or f"bulkhead-ram-kev-{status.lower()}-{idx}"
        tgt = paths[0] if paths else (purl or cid or "host")
        title_core = cid or (paths[0] if paths else "ELF Binary")
        title = f"BULKHEAD [{status}] {title_core}"
        _add(
            rule_id,
            title,
            sev,
            tgt,
            detail,
            technology=tech,
            purl=purl,
            kev_hint=kev_flag,
            extra_blob=f"{cid} {purl or ''} {' '.join(syms)}",
        )

    def _handle_observed_edge(ev: Dict[str, Any], idx: int) -> None:
        sink_kind = str(ev.get("sink_kind") or "NETWORK")
        src_proc = str(ev.get("source_proc") or "unknown")
        sink_uri = str(ev.get("sink_uri") or "")
        matches_base = bool(ev.get("matches_bundle_baseline", True))
        taint_c = int(ev.get("taint_c") or 0)
        taint_i = int(ev.get("taint_i") or 0)
        count = int(ev.get("count") or 1)
        if not matches_base and (taint_c > 0 or taint_i > 0):
            sev = "critical"
        elif not matches_base or sink_kind in ("MEMFD_EXEC", "CLOUD_API", "BPF_LOAD"):
            sev = "high"
        elif taint_c > 0 or taint_i > 0:
            sev = "medium"
        else:
            sev = "info"
        detail = (
            f"ObservedEdge {src_proc} -> {sink_uri} (sink_kind={sink_kind}, "
            f"baseline_match={matches_base}, taint_c={taint_c}, taint_i={taint_i}, count={count})"
        )
        _add(
            f"bulkhead-edge-{sink_kind.lower()}",
            f"BULKHEAD ObservedEdge [{sink_kind}]: {src_proc} -> {sink_uri}",
            sev,
            sink_uri or src_proc,
            detail,
            extra_blob=f"{ev.get('source_entry_hint') or ''} {ev.get('reproducer_ref') or ''}",
        )

    def _handle_security_finding(ev: Dict[str, Any], idx: int) -> None:
        trig = str(ev.get("trigger_reason") or ev.get("finding_uid") or f"bulkhead-finding-{idx}")
        title = str(ev.get("title") or f"BULKHEAD SecurityFinding [{trig}]")
        msg = str(ev.get("message") or title)
        tgt = str(ev.get("node_spiffe_id") or ev.get("remediation") or "host")
        sev = _ocsf_sev(ev.get("severity_id"))
        _add(trig, title, sev, tgt, msg, extra_blob=str(ev.get("remediation") or ""))

    def _dispatch_record(rec: Dict[str, Any], idx: int) -> None:
        schema = str(rec.get("schema") or "").lower()
        if schema == "ocsf.bulkhead.observed_edge/v1" or ("source_proc" in rec and "sink_uri" in rec):
            _handle_observed_edge(rec, idx)
            return
        if schema == "ocsf.bulkhead.security_finding/v1" or ("finding_uid" in rec and "severity_id" in rec):
            _handle_security_finding(rec, idx)
            return
        if (
            str(rec.get("predicateType") or "") == "https://bulkhead.dev/ObservedEdges/v1"
            and isinstance(rec.get("predicate"), dict)
        ):
            for j, edge in enumerate(rec["predicate"].get("edges") or [], 1):
                if isinstance(edge, dict):
                    _handle_observed_edge(edge, j)
            return
        # RamKevReport container
        ram_items: List[Dict[str, Any]] = []
        for key in ("advisory_findings", "untrusted_elf_findings", "findings"):
            val = rec.get(key)
            if isinstance(val, list):
                ram_items.extend(x for x in val if isinstance(x, dict))
        if ram_items:
            for j, item in enumerate(ram_items, 1):
                if "schema" in item and str(item.get("schema") or "").startswith("ocsf.bulkhead"):
                    _dispatch_record(item, j)
                else:
                    _handle_ram_kev_item(item, j)
            return
        # Single RamKevFinding record
        if "status" in rec and ("cve_id" in rec or "matched_elf_paths" in rec or "kev_catalog_entry" in rec):
            _handle_ram_kev_item(rec, idx)

    if isinstance(obj, list):
        for i, item in enumerate(obj, 1):
            if isinstance(item, dict):
                _dispatch_record(item, i)
        return out, raw_total
    if isinstance(obj, dict):
        _dispatch_record(obj, 1)
    return out, raw_total


def _parse_caplock(obj: Any) -> Tuple[List[Dict[str, Any]], int]:
    """Reverse-ingest `xonoxitron/caplock` `audit-mcp --json` reports and `ActionReceipt/v1` logs."""
    out: List[Dict[str, Any]] = []
    raw_total = 0

    def _add(
        rule_id: str,
        title: str,
        sev: str,
        target: str,
        detail: str,
        extra_blob: str = "",
    ) -> None:
        nonlocal raw_total
        raw_total += 1
        if len(out) >= _MAX_ENRICH_FINDINGS:
            return
        cves, cwes = _extract_ids(f"{rule_id} {title} {detail} {extra_blob}")
        out.append({
            "index": raw_total,
            "source_format": "caplock",
            "rule_id": rule_id,
            "title": title,
            "severity": _norm_severity(sev),
            "target": target,
            "technology": None,
            "cves": cves,
            "cwes": cwes,
            "detail": detail[:400],
        })

    def _handle_receipt(raw_rec: Dict[str, Any], idx: int) -> None:
        rec = raw_rec["receipt"] if isinstance(raw_rec.get("receipt"), dict) else raw_rec
        decision = str(rec.get("decision") or "ALLOW").upper()
        reason = str(rec.get("reason_code") or decision)
        target_uri = str(rec.get("target_uri") or rec.get("proxy_spiffe_id") or "mcp")
        tool_name = str(rec.get("tool_name") or "").strip()
        route_kind = str(rec.get("route_kind") or "mcp")
        method = str(rec.get("method") or "POST")
        if decision == "DENY":
            if any(tok in reason.upper() for tok in ("MANIFEST_DRIFT", "EPOCH_REVOKED", "TAINT", "CANARY", "CHEAT", "REPLAY")):
                sev = "critical"
            else:
                sev = "high"
        elif decision == "SHADOW_FINDING":
            sev = "medium"
        else:
            sev = "info"
        subject = f"{tool_name} @ {target_uri}" if tool_name else target_uri
        title = f"CAPLOCK ActionReceipt [{decision}/{reason}]: {subject}"
        detail = (
            f"route={route_kind} method={method} http_status={rec.get('http_status', 0)} "
            f"actor={rec.get('actor_spiffe_id') or 'anonymous'} taint_c={rec.get('taint_c', 0)} "
            f"taint_i={rec.get('taint_i', 0)} proxy_mode={rec.get('proxy_mode') or 'enforce'}"
        )
        _add(f"caplock-{reason.lower()}", title, sev, target_uri, detail, extra_blob=f"{tool_name} {reason}")

    def _handle_audit_report(rep: Dict[str, Any]) -> None:
        endpoint = str(rep.get("endpoint") or "mcp://unknown")
        for i, f in enumerate(rep.get("findings") or [], 1):
            if not isinstance(f, dict):
                continue
            kind = str(f.get("kind") or f.get("rule_id") or f"caplock-mcp-{i}")
            rule_id = str(f.get("rule_id") or kind)
            sev = str(f.get("severity") or "medium")
            subject = str(f.get("subject") or "").strip()
            detail = str(f.get("detail") or f.get("message") or kind)
            title = f"CAPLOCK MCP Audit [{kind}]: {subject or endpoint}"
            extra_cves = " ".join(str(c) for c in (f.get("cve_ids") or []))
            extra_cwe = str(f.get("cwe_id") or "")
            _add(rule_id, title, sev, subject or endpoint, detail, extra_blob=f"{endpoint} {extra_cves} {extra_cwe}")

    def _dispatch(rec: Dict[str, Any], idx: int) -> None:
        schema = str(rec.get("schema") or "").lower()
        inner_schema = str((rec.get("receipt") or {}).get("schema") or "").lower() if isinstance(rec.get("receipt"), dict) else ""
        if schema == "caplock.action_receipt/v1" or inner_schema == "caplock.action_receipt/v1":
            _handle_receipt(rec, idx)
            return
        if isinstance(rec.get("findings"), list) and ("endpoint" in rec or "auth_enforced" in rec or "risk_score" in rec):
            _handle_audit_report(rec)
            return
        if "decision" in rec and "reason_code" in rec and "target_uri" in rec:
            _handle_receipt(rec, idx)

    if isinstance(obj, list):
        for i, item in enumerate(obj, 1):
            if isinstance(item, dict):
                _dispatch(item, i)
        return out, raw_total
    if isinstance(obj, dict):
        _dispatch(obj, 1)
    return out, raw_total


def _looks_like_bulkhead_dict(obj: Dict[str, Any]) -> bool:
    schema = str(obj.get("schema") or "").lower()
    if schema in ("ocsf.bulkhead.observed_edge/v1", "ocsf.bulkhead.security_finding/v1"):
        return True
    if str(obj.get("predicateType") or "") == "https://bulkhead.dev/ObservedEdges/v1":
        return True
    if "advisory_findings" in obj or "untrusted_elf_findings" in obj:
        return True
    if "processes_scanned" in obj and ("reachable_in_ram_count" in obj or "findings" in obj):
        return True
    if "source_proc" in obj and "sink_uri" in obj and "sink_kind" in obj:
        return True
    return False


def _looks_like_caplock_dict(obj: Dict[str, Any]) -> bool:
    schema = str(obj.get("schema") or "").lower()
    if schema == "caplock.action_receipt/v1":
        return True
    inner = obj.get("receipt")
    if isinstance(inner, dict) and str(inner.get("schema") or "").lower() == "caplock.action_receipt/v1":
        return True
    if "endpoint" in obj and "auth_enforced" in obj and isinstance(obj.get("findings"), list):
        return True
    return False


def _parse_ndjson_dicts(text: str) -> Optional[List[Dict[str, Any]]]:
    objs: List[Dict[str, Any]] = []
    for line in text.splitlines():
        ln = line.strip()
        if not ln:
            continue
        try:
            item = json.loads(ln)
        except json.JSONDecodeError:
            return None
        if not isinstance(item, dict):
            return None
        objs.append(item)
    return objs if objs else None


def _detect_and_parse(raw_bytes: bytes, fmt: str) -> Tuple[str, List[Dict[str, Any]], int]:
    req_fmt = (fmt or "auto").strip().lower()
    if req_fmt not in _VALID_ENRICH_FORMATS:
        raise ValueError(f"Unsupported format {fmt!r}. Expected one of: {', '.join(_VALID_ENRICH_FORMATS)}.")

    stripped_bytes = raw_bytes.lstrip()
    if not stripped_bytes:
        raise ValueError("Empty input payload.")

    # Single-pass DefusedET XML parse (Burp / Nmap)
    if req_fmt in ("burp", "nmap") or (req_fmt == "auto" and stripped_bytes.startswith(b"<")):
        root = _safe_parse_xml(raw_bytes)
        tag = (root.tag or "").lower().split("}")[-1]
        if req_fmt == "burp" or (req_fmt == "auto" and (tag == "issues" or root.find(".//issue") is not None)):
            items, raw_total = _parse_burp_xml(root)
            return "burp", items, raw_total
        if req_fmt == "nmap" or (req_fmt == "auto" and tag == "nmaprun"):
            items, raw_total = _parse_nmap_xml(root)
            return "nmap", items, raw_total
        raise ValueError(f"Unrecognized XML root element <{root.tag}>; expected Burp <issues> or Nmap <nmaprun>.")

    text = raw_bytes.decode("utf-8", errors="replace").strip()

    # Try single JSON document first (SARIF, SBOM, Bulkhead, Caplock, Metamorph, eBPF-Sentinel JSON, or Nuclei JSON)
    try:
        parsed_json = json.loads(text)
    except json.JSONDecodeError:
        parsed_json = None

    if isinstance(parsed_json, dict):
        schema_tag = str(parsed_json.get("schema") or "").lower()
        if req_fmt == "bulkhead" or (req_fmt == "auto" and _looks_like_bulkhead_dict(parsed_json)):
            items, raw_total = _parse_bulkhead(parsed_json)
            return "bulkhead", items, raw_total
        if req_fmt == "caplock" or (req_fmt == "auto" and _looks_like_caplock_dict(parsed_json)):
            items, raw_total = _parse_caplock(parsed_json)
            return "caplock", items, raw_total
        if req_fmt == "metamorph" or (
            req_fmt == "auto"
            and (
                schema_tag.startswith("xonoxitron.metamorph")
                or "kev_and_cve_variants" in parsed_json
                or ("prior_art_reports" in parsed_json and "defense_bypass_precedents" in parsed_json)
            )
        ):
            items, raw_total = _parse_metamorph(parsed_json)
            return "metamorph", items, raw_total
        if req_fmt == "ebpf-sentinel" or (
            req_fmt == "auto"
            and (
                schema_tag.startswith("xonoxitron.ebpf-sentinel")
                or "kernel_sensors" in parsed_json
                or ("alerts" in parsed_json and any(k in parsed_json for k in ("sensor", "ebpf", "host", "schema")))
            )
        ):
            items, raw_total = _parse_ebpf_sentinel(parsed_json)
            return "ebpf-sentinel", items, raw_total
        if req_fmt == "sarif" or (
            req_fmt == "auto"
            and ("runs" in parsed_json and ("version" in parsed_json or "$schema" in parsed_json))
        ):
            items, raw_total = _parse_sarif(parsed_json)
            return "sarif", items, raw_total
        if req_fmt == "sbom" or (
            req_fmt == "auto"
            and (
                str(parsed_json.get("bomFormat") or "").lower() == "cyclonedx"
                or "spdxVersion" in parsed_json
                or ("components" in parsed_json and "specVersion" in parsed_json)
            )
        ):
            items, raw_total = _parse_sbom(parsed_json)
            return "sbom", items, raw_total
        if req_fmt in ("nuclei", "auto") and (
            "template-id" in parsed_json
            or "templateID" in parsed_json
            or "matched-at" in parsed_json
            or "info" in parsed_json
        ):
            items, raw_total = _parse_nuclei(text)
            return "nuclei", items, raw_total
        raise ValueError(
            "Unrecognized JSON finding schema; expected SARIF 2.1.0, CycloneDX/SPDX SBOM, "
            "Nuclei JSON, Bulkhead RAM-KEV/OCSF JSON, Caplock audit-mcp/ActionReceipt JSON, "
            "Metamorph JSON, or eBPF-Sentinel JSON."
        )

    if isinstance(parsed_json, list):
        first_dict = next((x for x in parsed_json if isinstance(x, dict)), None)
        if req_fmt == "bulkhead" or (req_fmt == "auto" and first_dict and _looks_like_bulkhead_dict(first_dict)):
            items, raw_total = _parse_bulkhead(parsed_json)
            return "bulkhead", items, raw_total
        if req_fmt == "caplock" or (req_fmt == "auto" and first_dict and _looks_like_caplock_dict(first_dict)):
            items, raw_total = _parse_caplock(parsed_json)
            return "caplock", items, raw_total
        if req_fmt == "ebpf-sentinel":
            items, raw_total = _parse_ebpf_sentinel(parsed_json)
            return "ebpf-sentinel", items, raw_total
        if req_fmt in ("nuclei", "auto"):
            items, raw_total = _parse_nuclei(text)
            return "nuclei", items, raw_total
        raise ValueError(f"JSON array payload is not valid for format={req_fmt!r}.")

    # NDJSON multi-line streams (Bulkhead ObservedEdgeV1/OcsfSecurityFinding, Caplock ActionReceiptV1, or Nuclei JSONL)
    ndjson_objs = _parse_ndjson_dicts(text)
    if ndjson_objs:
        if req_fmt == "bulkhead" or (req_fmt == "auto" and any(_looks_like_bulkhead_dict(o) for o in ndjson_objs)):
            items, raw_total = _parse_bulkhead(ndjson_objs)
            return "bulkhead", items, raw_total
        if req_fmt == "caplock" or (req_fmt == "auto" and any(_looks_like_caplock_dict(o) for o in ndjson_objs)):
            items, raw_total = _parse_caplock(ndjson_objs)
            return "caplock", items, raw_total

    # Try YAML for `ebpf-sentinel` (e.g. `xonoxitron.ebpf-sentinel.detection-bundle.v1`)
    # Strictly forbid YAML aliases/anchors (Billion Laughs DoS protection)
    if req_fmt == "ebpf-sentinel" or (
        req_fmt == "auto"
        and (
            "ebpf-sentinel" in text[:400].lower()
            or "kernel_sensors:" in text[:800]
            or "mitre_attack_techniques:" in text[:1200]
        )
    ):
        try:
            yobj = safe_load_yaml_no_aliases(text)
        except _YamlSecurityError:
            raise
        except Exception as exc:
            if req_fmt == "ebpf-sentinel":
                raise ValueError(f"Invalid eBPF-Sentinel YAML payload: {exc}") from exc
            yobj = None
        if isinstance(yobj, (dict, list)):
            items, raw_total = _parse_ebpf_sentinel(yobj)
            if items or req_fmt == "ebpf-sentinel":
                return "ebpf-sentinel", items, raw_total

    # Fallback: Nuclei JSONL (newline-delimited JSON objects)
    if req_fmt in ("nuclei", "auto"):
        try:
            items, raw_total = _parse_nuclei(text)
            if items:
                return "nuclei", items, raw_total
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Could not parse payload as Nuclei JSONL, SARIF, SBOM, Burp XML, Nmap XML, Bulkhead, Caplock, eBPF-Sentinel, or Metamorph: {exc}"
            ) from exc

    raise ValueError(f"Could not parse payload for format={req_fmt!r}.")


# ---------------------------------------------------------------------------
# 3. Deterministic Fingerprinting & Baseline Diff (`diff_findings`)
# ---------------------------------------------------------------------------


def _normalize_target_for_fp(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if raw.startswith(("http://", "https://")):
        p = urllib.parse.urlparse(raw)
        host = (p.hostname or "").lower()
        port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
        path = (p.path or "/").rstrip("/") or "/"
        return f"{p.scheme.lower()}://{host}{port}{path}"
    return re.sub(r"\s+", " ", raw).lower()


def finding_fingerprint(item: Dict[str, Any]) -> str:
    """Compute a stable, deterministic fingerprint (`fp_<16hex>`) for cross-run baseline diffing."""
    fmt = str(item.get("source_format") or "unknown").strip().lower()
    rule = str(item.get("rule_id") or "").strip().lower()
    tgt = _normalize_target_for_fp(str(item.get("target") or ""))
    cves = sorted(str(c).upper() for c in (item.get("cves") or []) if str(c).strip())
    title_norm = re.sub(r"\s+", " ", str(item.get("title") or "").strip().lower())
    canonical = json.dumps(
        [fmt, rule, tgt, cves, title_norm],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "fp_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _extract_findings_list(obj: Any) -> List[Dict[str, Any]]:
    if isinstance(obj, dict) and isinstance(obj.get("findings"), list):
        return [x for x in obj["findings"] if isinstance(x, dict)]
    if isinstance(obj, list):
        return [x for x in obj if isinstance(x, dict)]
    raise ValueError("diff_findings expects enriched result dicts (`{'findings': [...]}`) or lists of finding dicts.")


def diff_findings(
    baseline: Dict[str, Any] | Sequence[Dict[str, Any]],
    current: Dict[str, Any] | Sequence[Dict[str, Any]],
    *,
    fail_on_new: bool = False,
    fail_on: str = "none",
    epss_threshold_pct: float = 50.0,
) -> Dict[str, Any]:
    """Compare baseline vs current enriched findings into `NEW`, `FIXED`, `ESCALATED`, and `PERSISTING`.

    Evaluates BOTH `fail_on` (across all active current findings, including persisting KEV/Critical findings!)
    and `fail_on_new` (failing on any NEW or ESCALATED findings), returning normalized escalation deltas
    and structured `policy_violations`.
    """
    policy = (fail_on or "none").strip().lower()
    if policy not in _VALID_FAIL_ON:
        raise ValueError(f"fail_on must be one of {', '.join(_VALID_FAIL_ON)} (got {fail_on!r}).")
    epss_thresh = max(0.0, min(100.0, float(epss_threshold_pct)))

    base_list = _extract_findings_list(baseline)
    cur_list = _extract_findings_list(current)

    base_map: Dict[str, Dict[str, Any]] = {}
    for item in base_list:
        fp = str(item.get("fingerprint") or finding_fingerprint(item))
        base_map[fp] = {**item, "fingerprint": fp}

    cur_map: Dict[str, Dict[str, Any]] = {}
    for item in cur_list:
        fp = str(item.get("fingerprint") or finding_fingerprint(item))
        cur_map[fp] = {**item, "fingerprint": fp}

    new_items: List[Dict[str, Any]] = []
    fixed_items: List[Dict[str, Any]] = []
    escalated_items: List[Dict[str, Any]] = []
    persisting_items: List[Dict[str, Any]] = []

    for fp, cur in cur_map.items():
        prev = base_map.get(fp)
        if prev is None:
            new_items.append(
                {
                    **cur,
                    "diff_status": "NEW",
                    "reason": "New finding not present in baseline",
                    "epss_delta": None,
                }
            )
            continue

        prev_prio = str(prev.get("priority") or "P3-INFO")
        cur_prio = str(cur.get("priority") or "P3-INFO")
        prev_sev = _norm_severity(str(prev.get("effective_severity") or prev.get("severity") or "info"))
        cur_sev = _norm_severity(str(cur.get("effective_severity") or cur.get("severity") or "info"))
        prev_kev = bool(prev.get("kev_active"))
        cur_kev = bool(cur.get("kev_active"))
        prev_epss = float(prev.get("max_epss_percent") or 0.0)
        cur_epss = float(cur.get("max_epss_percent") or 0.0)
        epss_delta = round(cur_epss - prev_epss, 1)

        reasons: List[str] = []
        if _PRIORITY_ORDER.get(cur_prio, 9) < _PRIORITY_ORDER.get(prev_prio, 9):
            reasons.append(f"Priority escalated {prev_prio} -> {cur_prio}")
        if cur_kev and not prev_kev:
            reasons.append("CISA KEV newly active")
        if _SEV_RANK.get(cur_sev, 0) > _SEV_RANK.get(prev_sev, 0):
            reasons.append(f"Severity escalated {prev_sev} -> {cur_sev}")
        if epss_delta >= 10.0 and cur_epss >= epss_thresh:
            reasons.append(f"EPSS spiked +{epss_delta:.1f}% ({prev_epss:.1f}% -> {cur_epss:.1f}%)")

        if reasons:
            if epss_delta >= 0.1 and not any("EPSS" in r for r in reasons):
                reasons.append(f"EPSS +{epss_delta:.1f}%")
            escalated_items.append(
                {
                    **cur,
                    "diff_status": "ESCALATED",
                    "previous_priority": prev_prio,
                    "prev_priority": prev_prio,
                    "previous_severity": prev_sev,
                    "previous_kev_active": prev_kev,
                    "epss_delta": epss_delta,
                    "reason": "; ".join(reasons),
                }
            )
        else:
            persisting_items.append(
                {
                    **cur,
                    "diff_status": "PERSISTING",
                    "previous_priority": prev_prio,
                    "prev_priority": prev_prio,
                    "previous_severity": prev_sev,
                    "previous_kev_active": prev_kev,
                    "epss_delta": epss_delta,
                    "reason": f"Persisting ({cur_prio})",
                }
            )

    for fp, prev in base_map.items():
        if fp not in cur_map:
            fixed_items.append(
                {
                    **prev,
                    "diff_status": "FIXED",
                    "reason": "Resolved since baseline",
                    "epss_delta": None,
                }
            )

    def _sort_key(x: Dict[str, Any]) -> Tuple[int, int, str]:
        return (
            _PRIORITY_ORDER.get(str(x.get("priority") or "P3-INFO"), 9),
            -_SEV_RANK.get(_norm_severity(str(x.get("effective_severity") or x.get("severity") or "info")), 0),
            str(x.get("fingerprint") or ""),
        )

    new_items.sort(key=_sort_key)
    escalated_items.sort(key=_sort_key)
    persisting_items.sort(key=_sort_key)
    fixed_items.sort(key=_sort_key)

    # Evaluate CI policy across ALL active findings (NEW + ESCALATED + PERSISTING) plus fail_on_new
    policy_violations: List[Dict[str, Any]] = []
    seen_viol_fp: set[str] = set()

    for item in (*new_items, *escalated_items, *persisting_items):
        fp = str(item.get("fingerprint") or "")
        eff_sev = _norm_severity(str(item.get("effective_severity") or item.get("severity") or "info"))
        kev_active = bool(item.get("kev_active"))
        max_epss = float(item.get("max_epss_percent") or 0.0)
        diff_st = str(item.get("diff_status") or "PERSISTING")

        viol_reasons: List[str] = []
        if policy == "kev" and (kev_active or max_epss >= epss_thresh):
            viol_reasons.append(f"{diff_st}: CISA KEV active or EPSS {max_epss:.1f}% >= {epss_thresh:.1f}%")
        elif policy in ("critical", "high", "medium", "low"):
            if _SEV_RANK.get(eff_sev, 0) >= _SEV_RANK[policy] or kev_active:
                viol_reasons.append(f"{diff_st}: severity={eff_sev} meets/exceeds fail_on={policy}")

        if fail_on_new and diff_st in ("NEW", "ESCALATED"):
            if diff_st == "NEW":
                viol_reasons.append("New finding introduced (fail_on_new=true)")
            else:
                viol_reasons.append(f"Escalated finding ({item.get('reason') or 'escalated'})")

        if viol_reasons and fp not in seen_viol_fp:
            seen_viol_fp.add(fp)
            policy_violations.append(
                {
                    "fingerprint": fp,
                    "diff_status": diff_st,
                    "rule_id": item.get("rule_id") or "",
                    "title": item.get("title") or "",
                    "priority": item.get("priority") or "P3-INFO",
                    "severity": eff_sev,
                    "target": item.get("target") or "",
                    "reason": "; ".join(viol_reasons),
                }
            )

    policy_passed = len(policy_violations) == 0
    summary = {
        "baseline_count": len(base_map),
        "current_count": len(cur_map),
        "new_count": len(new_items),
        "fixed_count": len(fixed_items),
        "escalated_count": len(escalated_items),
        "persisting_count": len(persisting_items),
        "fail_on": policy,
        "fail_on_new": bool(fail_on_new),
        "epss_threshold_pct": epss_thresh,
        "policy_passed": policy_passed,
        "policy_violation_count": len(policy_violations),
    }

    md_lines = [
        "# Boresight Findings Diff Report",
        "",
        f"- **Baseline**: {summary['baseline_count']} | **Current**: {summary['current_count']}",
        f"- **NEW**: {summary['new_count']} | **ESCALATED**: {summary['escalated_count']} | "
        f"**PERSISTING**: {summary['persisting_count']} | **FIXED**: {summary['fixed_count']}",
        f"- **Policy Gate (`fail_on={policy}`, `fail_on_new={summary['fail_on_new']}`)**: "
        f"{'PASS' if policy_passed else f'FAIL ({len(policy_violations)} violations)'}",
    ]
    if policy_violations:
        md_lines.append("\n## Policy Violations")
        for v in policy_violations[:30]:
            md_lines.append(
                f"- **[{v['priority']}]** {_escape_md_inline(v['title'], 160)}: {_escape_md_inline(v['reason'], 200)}"
            )
    for label, bucket in (
        ("New Findings", new_items),
        ("Escalated Findings", escalated_items),
        ("Fixed Findings", fixed_items),
    ):
        if not bucket:
            continue
        md_lines.append(f"\n## {label} ({len(bucket)})")
        for f in bucket[:30]:
            esc_note = (
                f" ({_escape_md_inline(f.get('reason') or '', 160)})"
                if f.get("diff_status") == "ESCALATED"
                else ""
            )
            md_lines.append(
                f"- **[{f.get('priority') or 'P3-INFO'}]** {_escape_md_inline(f.get('title') or '', 160)} "
                f"(`{_escape_md_code(f.get('target') or f.get('rule_id') or '', 100)}`, `{f['fingerprint']}`){esc_note}"
            )

    return {
        "summary": summary,
        "new": new_items,
        "fixed": fixed_items,
        "escalated": escalated_items,
        "persisting": persisting_items,
        "policy_violations": policy_violations,
        "markdown": "\n".join(md_lines).strip() + "\n",
    }


# ---------------------------------------------------------------------------
# 4. Offline Enrichment Engine (`enrich_findings` with Batched Query Encoding)
# ---------------------------------------------------------------------------


def enrich_findings(
    rt: "ToolRuntime",
    payload: str | bytes,
    *,
    fmt: str = "auto",
    max_bytes: int = MAX_ENRICH_BYTES,
    limit: int = 3,
    fail_on: str = "none",
    epss_threshold_pct: float = 50.0,
) -> Dict[str, Any]:
    """Parse and enrich Nuclei/Burp/SARIF/Nmap/SBOM/eBPF-Sentinel/Metamorph findings 100% offline."""
    t0 = time.perf_counter()
    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    cap = min(max(int(max_bytes or MAX_ENRICH_BYTES), 1024), MAX_ENRICH_BYTES)
    if len(raw_bytes) > cap:
        raise ValueError(f"Payload exceeds maximum allowed size of {cap:,} bytes.")
    if not raw_bytes.strip():
        raise ValueError("Empty payload provided to enrich_findings.")

    policy = (fail_on or "none").strip().lower()
    if policy not in _VALID_FAIL_ON:
        raise ValueError(f"fail_on must be one of {', '.join(_VALID_FAIL_ON)} (got {fail_on!r}).")
    lim = min(max(int(limit or 3), 1), 10)
    epss_thresh = max(0.0, min(100.0, float(epss_threshold_pct)))

    detected_fmt, parsed, raw_input_findings = _detect_and_parse(raw_bytes, fmt)
    truncated = raw_input_findings > len(parsed)

    # Pass 1: Resolve CVE & OSV intelligence + prepare canonical search queries for every finding
    prepared: List[Dict[str, Any]] = []
    unique_queries: List[str] = []
    unique_q_set: set[str] = set()

    def _register_q(q_str: str) -> None:
        if q_str and q_str not in unique_q_set:
            unique_q_set.add(q_str)
            unique_queries.append(q_str)

    for item in parsed:
        cve_rows: List[Dict[str, Any]] = []
        seen_cves: set[str] = set()
        osv_hits: List[Dict[str, Any]] = []

        # OSV semver lookup when `osv_advisories` table is populated
        eco: Optional[str] = None
        osv_pkg: Optional[str] = None
        osv_ver: Optional[str] = None
        if item.get("purl"):
            eco, osv_pkg, osv_ver = _parse_purl(str(item["purl"]))
        elif item.get("technology"):
            osv_pkg, osv_ver = cve_mod.parse_tech(str(item["technology"]))
        if osv_pkg:
            osv_hits = _lookup_osv_advisories(
                rt.db,
                package=osv_pkg,
                version=osv_ver,
                ecosystem=eco,
                limit=lim,
            )

        explicit_cves = list(item["cves"])
        for adv in osv_hits:
            for alias in adv.get("aliases") or []:
                al = str(alias).upper()
                if al.startswith("CVE-") and al not in explicit_cves:
                    explicit_cves.append(al)

        for cid in explicit_cves:
            row = cve_mod.get_cve(rt.db, cid)
            if row and row["id"] not in seen_cves:
                seen_cves.add(row["id"])
                cve_rows.append(row)

        if item.get("technology") and len(cve_rows) < lim:
            t_name, t_ver = cve_mod.parse_tech(item["technology"])
            cand_cves = cve_mod.cves_for(rt.db, t_name or item["technology"], lim * 4)
            for c in cand_cves:
                if c["id"] in seen_cves:
                    continue
                if t_ver and cve_mod.same_product(t_name, c) and cve_mod.looks_affected(t_ver, c) == "unlikely":
                    continue
                seen_cves.add(c["id"])
                full_c = cve_mod.get_cve(rt.db, c["id"]) or c
                cve_rows.append(full_c)
                if len(cve_rows) >= lim:
                    break

        cwes = list(item["cwes"])
        for c in cve_rows[:5]:
            if c.get("cwe") and c["cwe"] not in cwes:
                cwes.append(str(c["cwe"]))

        search_q = " ".join(
            p
            for p in [item["title"], " ".join(explicit_cves[:2]), " ".join(cwes[:2]), item.get("technology") or ""]
            if p
        ).strip()[:280]
        cwe_q = cwes[0] if cwes else search_q
        _register_q(search_q)
        _register_q(cwe_q)

        prepared.append({
            "item": item,
            "cve_rows": cve_rows,
            "osv_hits": osv_hits,
            "cwes": cwes,
            "search_q": search_q,
            "cwe_q": cwe_q,
        })

    # Pass 2: Batch-encode ALL unique finding queries ONCE (3-5x faster on 250-finding scans!)
    precomputed_vecs: Dict[str, Any] = {}
    se = rt.search_engine
    try:
        hyb_params = inspect.signature(se.hybrid_search).parameters
        supports_query_vec = "query_vec" in hyb_params
    except Exception:
        supports_query_vec = False

    if unique_queries and se.embedder.available and supports_query_vec:
        try:
            from ..engine.embeddings import expand_security_query

            expanded = [expand_security_query(q) for q in unique_queries]
            mat = se.embedder.encode(expanded, is_query=True)
            for q_orig, vec in zip(unique_queries, mat):
                precomputed_vecs[q_orig] = vec
        except Exception:
            precomputed_vecs.clear()

    # Memoize per-call `(query, scope, source, limit)` lookups and per-class bypasses
    search_memo: Dict[Tuple[str, str, Optional[str], int], List[Dict[str, Any]]] = {}
    bypass_memo: Dict[str, List[Dict[str, Any]]] = {}

    def _cached_search(q_str: str, scope: str, source: Optional[str], k: int) -> List[Dict[str, Any]]:
        if not q_str:
            return []
        key = (q_str, scope, source, k)
        hit = search_memo.get(key)
        if hit is not None:
            return hit
        try:
            kwargs: Dict[str, Any] = {"scope": scope, "mode": "hybrid", "limit": k}
            if source is not None:
                kwargs["source"] = source
            if supports_query_vec and q_str in precomputed_vecs:
                kwargs["query_vec"] = precomputed_vecs[q_str]
            res = se.hybrid_search(q_str, **kwargs)
            rows = res.get("results", [])
        except Exception:
            rows = []
        search_memo[key] = rows
        return rows

    def _tech_hit(src: str, q_str: str, k: int = 2) -> List[Dict[str, Any]]:
        return [
            {
                "id": x.get("id"),
                "title": x.get("title"),
                "topic": x.get("topic"),
                "snippet": (x.get("snippet") or "")[:240],
                "url": x.get("url"),
            }
            for x in _cached_search(q_str, "techniques", src, k)
        ]

    # Pass 3: Assemble enriched records, fingerprints & CI policy violations
    enriched: List[Dict[str, Any]] = []
    p_counts = {"P0-KEV": 0, "P1-HIGH": 0, "P2-MED": 0, "P3-INFO": 0}
    kev_matches = 0
    all_nuclei_cmds: List[str] = []
    policy_violations: List[Dict[str, Any]] = []

    for entry in prepared:
        item = entry["item"]
        cve_rows = entry["cve_rows"]
        osv_hits = entry["osv_hits"]
        cwes = entry["cwes"]
        search_q = entry["search_q"]
        cwe_q = entry["cwe_q"]

        cve_intel: List[Dict[str, Any]] = []
        kev_active = bool(item.get("kev_hint"))
        max_epss = 0.0
        max_cvss: Optional[float] = None
        finding_nuclei: List[str] = []

        for c in cve_rows[:5]:
            in_kev = bool(c.get("kev"))
            epss_pct = round(float(c["epss"]) * 100.0, 1) if c.get("epss") is not None else None
            cvss = float(c["cvss"]) if c.get("cvss") is not None else None
            if in_kev:
                kev_active = True
            if epss_pct is not None and epss_pct > max_epss:
                max_epss = epss_pct
            if cvss is not None and (max_cvss is None or cvss > max_cvss):
                max_cvss = cvss
            ncmd = f"nuclei -id {c['id']} -u <target>" if c.get("template_path") else None
            if ncmd:
                finding_nuclei.append(ncmd)
                if ncmd not in all_nuclei_cmds:
                    all_nuclei_cmds.append(ncmd)
            cve_intel.append({
                "id": c["id"],
                "name": c.get("name"),
                "severity": c.get("severity"),
                "cvss": cvss,
                "in_cisa_kev": in_kev,
                "epss_percent": epss_pct,
                "cwe": c.get("cwe"),
                "nuclei_command": ncmd,
            })

        eff_sev = item["severity"]
        for ci in cve_intel:
            csev = _norm_severity(ci.get("severity"))
            if _SEV_RANK.get(csev, 0) > _SEV_RANK.get(eff_sev, 0):
                eff_sev = csev
        for adv in osv_hits:
            asev = _norm_severity(adv.get("severity"))
            if _SEV_RANK.get(asev, 0) > _SEV_RANK.get(eff_sev, 0):
                eff_sev = asev
            if adv.get("cvss") is not None:
                acvss = float(adv["cvss"])
                if max_cvss is None or acvss > max_cvss:
                    max_cvss = acvss

        if kev_active or max_epss >= epss_thresh:
            priority = "P0-KEV"
        elif eff_sev in ("critical", "high") or (max_cvss is not None and max_cvss >= 7.0):
            priority = "P1-HIGH"
        elif eff_sev == "medium" or (max_cvss is not None and max_cvss >= 4.0):
            priority = "P2-MED"
        else:
            priority = "P3-INFO"

        p_counts[priority] += 1
        if kev_active:
            kev_matches += 1

        h1_hits = _cached_search(search_q, "reports", None, lim)
        h1_precedents = [
            {
                "id": h.get("id"),
                "title": h.get("title"),
                "program": h.get("program"),
                "severity": h.get("severity"),
                "bounty_usd": h.get("bounty_usd"),
                "url": h.get("url"),
            }
            for h in h1_hits[:lim]
        ]
        bounties = [float(h["bounty_usd"]) for h in h1_precedents if h.get("bounty_usd")]
        med_bounty = _quartiles(bounties)["median"]

        mitre_cwe = _tech_hit("MITRE-CWE", cwe_q, 2)
        mitre_attack = _tech_hit("MITRE-ATTACK", search_q, 2)
        mitre_capec = _tech_hit("MITRE-CAPEC", cwe_q, 1)
        owasp_fix = _tech_hit("OWASP-CheatSheets", search_q, 2)
        sigmahq = _tech_hit("SigmaHQ", search_q, 2)

        bypasses: List[Dict[str, Any]] = []
        cdef = class_of(item["title"])
        if cdef.id != "OTHER":
            if cdef.id not in bypass_memo:
                try:
                    bp = rt.execute(
                        "boresight_find_bypasses",
                        {"topic": cdef.name, "limit": 2, "excerpt_chars": 260},
                        caller="workflow",
                        record_audit=False,
                    )["data"]
                    bypass_memo[cdef.id] = [
                        {
                            "id": b["id"],
                            "title": b["title"],
                            "program": b.get("program"),
                            "got_past": b.get("got_past", []),
                        }
                        for b in (bp.get("results") or [])[:2]
                    ]
                except Exception:
                    bypass_memo[cdef.id] = []
            bypasses = bypass_memo[cdef.id]

        fp = finding_fingerprint(item)
        rec = {
            **item,
            "fingerprint": fp,
            "effective_severity": eff_sev,
            "priority": priority,
            "kev_active": kev_active,
            "max_epss_percent": max_epss,
            "max_cvss": max_cvss,
            "cwes": _dedupe_str(cwes, 8),
            "cve_intelligence": cve_intel,
            "osv_advisories": osv_hits,
            "nuclei_commands": finding_nuclei,
            "h1_precedents": h1_precedents,
            "empirical_median_bounty_usd": med_bounty,
            "bypasses": bypasses,
            "mitre_attack": mitre_attack,
            "mitre_cwe": mitre_cwe,
            "mitre_capec": mitre_capec,
            "owasp_remediation": owasp_fix,
            "sigmahq_detection": sigmahq,
        }
        enriched.append(rec)

        violated = False
        reason = ""
        if policy == "kev" and (kev_active or max_epss >= epss_thresh):
            violated = True
            reason = "CISA KEV active or EPSS above threshold"
        elif policy in ("critical", "high", "medium", "low"):
            if _SEV_RANK.get(eff_sev, 0) >= _SEV_RANK[policy] or kev_active:
                violated = True
                reason = f"severity={eff_sev} meets/exceeds fail_on={policy}"
        if violated:
            policy_violations.append({
                "index": item["index"],
                "fingerprint": fp,
                "rule_id": item["rule_id"],
                "title": item["title"],
                "priority": priority,
                "severity": eff_sev,
                "target": item["target"],
                "reason": reason,
            })

    enriched.sort(
        key=lambda x: (
            _PRIORITY_ORDER.get(x["priority"], 9),
            0 if x["kev_active"] else 1,
            -float(x["max_epss_percent"] or 0.0),
            -float(x["max_cvss"] or 0.0),
            -_SEV_RANK.get(x["effective_severity"], 0),
        )
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    summary = {
        "format_detected": detected_fmt,
        "raw_input_findings": raw_input_findings,
        "total_findings": len(enriched),
        "truncated": truncated,
        "unique_queries_batched": len(precomputed_vecs),
        "p0_kev": p_counts["P0-KEV"],
        "p1_high": p_counts["P1-HIGH"],
        "p2_med": p_counts["P2-MED"],
        "p3_info": p_counts["P3-INFO"],
        "kev_matches": kev_matches,
        "nuclei_ready": len(all_nuclei_cmds),
        "fail_on": policy,
        "policy_passed": len(policy_violations) == 0,
        "policy_violation_count": len(policy_violations),
        "elapsed_ms": elapsed_ms,
    }

    markdown = _render_enrich_markdown(summary, enriched, all_nuclei_cmds, policy_violations)
    sarif = _render_enrich_sarif(enriched)

    return {
        "format_detected": detected_fmt,
        "summary": summary,
        "findings": enriched,
        "nuclei_commands": all_nuclei_cmds,
        "policy_violations": policy_violations,
        "markdown": markdown,
        "sarif": sarif,
    }


def _render_enrich_markdown(
    summary: Dict[str, Any],
    findings: Sequence[Dict[str, Any]],
    nuclei_cmds: Sequence[str],
    violations: Sequence[Dict[str, Any]],
) -> str:
    trunc_note = (
        f" (truncated from {summary['raw_input_findings']:,} raw input findings to {_MAX_ENRICH_FINDINGS})"
        if summary.get("truncated")
        else ""
    )
    lines = [
        f"# Boresight Offline Enrichment Report ({summary['format_detected'].upper()})",
        "",
        f"> Enriched {summary['total_findings']} findings{trunc_note} 100% offline in {summary['elapsed_ms']} ms.",
        "",
        "## Triage Summary",
        f"- **P0-KEV (Immediate)**: {summary['p0_kev']} | **P1-HIGH**: {summary['p1_high']} | **P2-MED**: {summary['p2_med']} | **P3-INFO**: {summary['p3_info']}",
        f"- **CISA KEV Matches**: {summary['kev_matches']} | **Nuclei Verification Commands**: {summary['nuclei_ready']}",
        f"- **CI Gate (`--fail-on {summary['fail_on']}`)**: {'PASS' if summary['policy_passed'] else f'FAIL ({len(violations)} violations)'}",
        "",
        "## Prioritized Findings",
    ]
    for f in findings:
        kev_badge = " **[CISA KEV]**" if f["kev_active"] else ""
        b_txt = (
            f" | Est. Median Bounty: ${f['empirical_median_bounty_usd']:,}"
            if f["empirical_median_bounty_usd"]
            else ""
        )
        safe_title = _escape_md_inline(f["title"], 220)
        lines.append(
            f"\n### [{f['priority']}] {safe_title}{kev_badge} ({f['effective_severity'].upper()}{b_txt})"
        )
        if f["target"]:
            lines.append(
                f"- **Target**: `{_escape_md_code(f['target'], 200)}` | "
                f"**Rule**: `{_escape_md_code(f['rule_id'], 120)}` | "
                f"**Fingerprint**: `{f['fingerprint']}`"
            )
        else:
            lines.append(
                f"- **Rule**: `{_escape_md_code(f['rule_id'], 120)}` | **Fingerprint**: `{f['fingerprint']}`"
            )
        if f["cve_intelligence"]:
            c_bits = ", ".join(
                f"`{_escape_md_code(c['id'], 32)}` (CVSS {c['cvss'] or 'n/a'}, EPSS {c['epss_percent'] or 0}%{' KEV' if c['in_cisa_kev'] else ''})"
                for c in f["cve_intelligence"][:3]
            )
            lines.append(f"- **CVE Intelligence**: {c_bits}")
        if f.get("osv_advisories"):
            o_bits = ", ".join(
                f"`{_escape_md_code(o['id'], 40)}` ({_escape_md_inline(o.get('package') or '', 60)})"
                for o in f["osv_advisories"][:3]
            )
            lines.append(f"- **OSV Advisories**: {o_bits}")
        if f["h1_precedents"]:
            h_bits = "; ".join(
                f"#{h['id']} {_escape_md_inline((h.get('title') or '')[:64], 80)}"
                for h in f["h1_precedents"][:2]
            )
            lines.append(f"- **HackerOne Precedents**: {h_bits}")
        if f["mitre_attack"]:
            lines.append(f"- **MITRE ATT&CK**: {_escape_md_inline(f['mitre_attack'][0]['title'], 140)}")
        if f["owasp_remediation"]:
            lines.append(f"- **OWASP Remediation**: {_escape_md_inline(f['owasp_remediation'][0]['title'], 140)}")
        if f["sigmahq_detection"]:
            lines.append(f"- **SigmaHQ Detection**: {_escape_md_inline(f['sigmahq_detection'][0]['title'], 140)}")

    if nuclei_cmds:
        lines.append("\n## Nuclei Verification Commands\n```bash")
        for cmd in nuclei_cmds[:15]:
            lines.append(_sanitize_fenced_line(cmd))
        lines.append("```")

    return "\n".join(lines).strip() + "\n"


def _render_enrich_sarif(findings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in findings:
        rid = str(f["rule_id"] or f"boresight-{f['index']}")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"][:120],
                "shortDescription": {"text": f["title"][:240]},
                "properties": {
                    "tags": list(dict.fromkeys(["security", f["priority"], *f["cwes"][:3]])),
                },
            }
        cve_str = ", ".join(c["id"] for c in f["cve_intelligence"][:3])
        fix_str = f["owasp_remediation"][0]["title"] if f["owasp_remediation"] else ""
        msg = f"[{f['priority']}] {f['title']}"
        if cve_str:
            msg += f" | CVEs: {cve_str}"
        if fix_str:
            msg += f" | Fix: {fix_str}"
        entry: Dict[str, Any] = {
            "ruleId": rid,
            "level": level_map.get(f["effective_severity"], "note"),
            "message": {"text": msg},
            "partialFingerprints": {"boresight/v1": f["fingerprint"]},
            "properties": {
                "boresight_priority": f["priority"],
                "boresight_fingerprint": f["fingerprint"],
                "kev_active": f["kev_active"],
                "max_epss_percent": f["max_epss_percent"],
                "max_cvss": f["max_cvss"],
                "h1_precedents": [h["id"] for h in f["h1_precedents"][:3]],
                "empirical_median_bounty_usd": f["empirical_median_bounty_usd"],
            },
        }
        if f["target"]:
            entry["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": str(f["target"])}}}
            ]
        results.append(entry)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": APP_NAME,
                        "version": __version__,
                        "informationUri": "https://github.com/xonoxitron/boresight",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
