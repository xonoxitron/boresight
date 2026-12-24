"""First-class Boresight operator workflows: Target Attack Dossier (`hunt_target`)
and Scanner/SBOM Enrichment (`enrich_findings`).

100% offline: operates purely against the local SQLite + FTS5 + Int8 vector KB.
"""

from __future__ import annotations

import base64
import json
import re
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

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
_HIGH_VALUE_HOST_RE = re.compile(
    r"(?:^|[.-])(admin|api|auth|sso|login|oauth|graphql|internal|staging|stage|dev|qa|beta|uat|corp|vpn|portal|dashboard|webhook|upload|cms|jenkins|gitlab|grafana|kibana|metrics|vault|consul|k8s)(?:[.-]|$)",
    re.IGNORECASE,
)

_PRIORITY_ORDER = {"P0-KEV": 0, "P1-HIGH": 1, "P2-MED": 2, "P3-INFO": 3}
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "informational": 0, "none": 0}
_VALID_ENRICH_FORMATS = ("auto", "nuclei", "burp", "sarif", "nmap", "sbom")
_VALID_FAIL_ON = ("none", "kev", "critical", "high", "medium", "low")


def _norm_severity(raw: Optional[str]) -> str:
    s = (raw or "").strip().lower()
    if s in ("critical", "crit"):
        return "critical"
    if s in ("high", "error"):
        return "high"
    if s in ("medium", "med", "moderate", "warning", "warn"):
        return "medium"
    if s in ("low", "note"):
        return "low"
    if s in ("info", "informational", "information"):
        return "info"
    return "info"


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
        # Probe target name as software stack too (useful for GitLab, WordPress, Grafana, Shopify, etc.)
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
    lines: List[str] = [
        f"# Target Attack Dossier: {summary['matched_program'] or target}",
        "",
        f"> Generated 100% offline by {APP_NAME} v{__version__} in {summary['elapsed_ms']} ms. "
        "Confirm every host and test against authorized program scope before testing.",
        "",
        "## Executive Snapshot",
        f"- **Target**: `{target}`" + (f" (matched HackerOne program: **{summary['matched_program']}**)" if summary["matched_program"] else " (no exact HackerOne program history)"),
        f"- **Focus**: `{focus}`" if focus else "- **Focus**: Full program baseline",
        f"- **Technologies**: {', '.join(f'`{t}`' for t in tech)}" if tech else "- **Technologies**: Auto-probed from target name",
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
    lines.append(f"- **Priority Vulnerability Classes**: {', '.join(summary['priority_topics'])}")

    if prog_history:
        lines.append("\n## Program Intelligence & Signal Calibration")
        top_cls = ", ".join(f"{c['vuln_class']} ({c['reports']})" for c in prog_history.get("by_class", [])[:6])
        if top_cls:
            lines.append(f"- **Top Disclosed Classes**: {top_cls}")
        if prog_history.get("more_than_usual"):
            lines.append(f"- **Over-Represented Here**: {', '.join(prog_history['more_than_usual'])}")
        if prog_history.get("rarely_disclosed_here"):
            lines.append(f"- **Rarely Disclosed Here (well defended or under-tested)**: {', '.join(prog_history['rarely_disclosed_here'])}")
        if prog_history.get("often_rejected"):
            rej = ", ".join(
                f"{x['vuln_class']} ({x['informative_or_na']}/{x['of']})" for x in prog_history["often_rejected"]
            )
            lines.append(f"- **High Informative / N/A Rejection Risk**: {rej}")
        paid = prog_history.get("best_paid") or []
        if paid:
            lines.append("\n### Highest-Paid Precedents")
            for r in paid[:5]:
                b_str = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "undisclosed"
                lines.append(f"- **#{r['id']}** {r['title']} ({r.get('vuln_class')}, {r.get('severity') or 'n/a'}, {b_str})")

    if attack_surface:
        lines.append("\n## Chaos Attack Surface (Verify Scope First)")
        roots = attack_surface.get("root_domains") or []
        if roots:
            lines.append(
                "- **Root Domains**: "
                + ", ".join(f"`{r['domain']}` ({r['subdomains']:,})" for r in roots[:8])
            )
        hv = attack_surface.get("high_value_hosts") or []
        if hv:
            lines.append("- **High-Value Candidate Hosts**:")
            for h in hv[:15]:
                lines.append(f"  - `{h}`")

    if stack_cves:
        lines.append("\n## Stack CVEs & Nuclei Confirmation Checks")
        for grp in stack_cves:
            lines.append(f"\n### Stack: `{grp['technology']}`")
            for c in grp["cves"][:6]:
                is_kev = c.get("exploited_in_the_wild") or c.get("in_cisa_kev")
                epss_v = c.get("exploit_likelihood_percent") if c.get("exploit_likelihood_percent") is not None else c.get("epss_percent")
                kev_tag = " **[CISA KEV]**" if is_kev else ""
                epss_tag = f" | EPSS {epss_v}%" if epss_v is not None else ""
                cvss_tag = f" | CVSS {c['cvss']}" if c.get("cvss") is not None else ""
                lines.append(f"- **{c['id']}**{kev_tag} ({c.get('severity') or 'n/a'}{cvss_tag}{epss_tag}): {c.get('name') or ''}")
        if nuclei_commands:
            lines.append("\n```bash")
            for cmd in nuclei_commands[:10]:
                lines.append(cmd)
            lines.append("```")

    if test_plan and test_plan.get("classes"):
        lines.append(f"\n## Feature Test Plan (`{focus}`)")
        for c in test_plan["classes"][:6]:
            n_rep = c.get("reports", c.get("matching_reports", 0))
            lift = c.get("vs_usual", c.get("lift", 1.0))
            lines.append(
                f"- **{c['vuln_class']}**: {n_rep} matching reports (lift {lift}x)"
            )

    if playbooks:
        lines.append("\n## Reproduction Playbooks & PoC Precedents")
        for pb in playbooks:
            lines.append(f"\n### {pb['topic']} ({pb['total_reports']} disclosed reports)")
            for ex in (pb.get("examples") or [])[:3]:
                b_str = f", ${int(ex['bounty_usd']):,}" if ex.get("bounty_usd") else ""
                lines.append(f"- **#{ex['id']}** {ex['title']} ({ex.get('program') or ''}{b_str})")
                reqs = ex.get("requests_seen") or []
                if reqs:
                    lines.append(f"  - Requests: `{reqs[0]}`")

    if bypasses:
        lines.append("\n## Relevant Protection Bypasses")
        for b in bypasses[:5]:
            got = ", ".join(b.get("got_past") or [])
            lines.append(f"- **#{b['id']}** {b['title']} ({b.get('program') or ''}) - bypassed: {got}")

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
            lines.append(f"- **{it.get('title') or it.get('topic')}**: {(it.get('snippet') or '').replace(chr(10), ' ')[:180]}")

    return "\n".join(lines).strip() + "\n"


# ---------------------------------------------------------------------------
# 2. Scanner & SBOM Enrichment (`enrich_findings`)
# ---------------------------------------------------------------------------


def _parse_nuclei(text: str) -> List[Dict[str, Any]]:
    raw_items: List[Dict[str, Any]] = []
    stripped = text.strip()
    if not stripped:
        return []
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
        blob = " ".join([tid, name, desc, " ".join(str(t) for t in tags), " ".join(str(x) for x in raw_cves), " ".join(str(x) for x in raw_cwes)])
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
    return out


def _parse_burp_xml(raw_bytes: bytes) -> List[Dict[str, Any]]:
    root = _safe_parse_xml(raw_bytes)
    issues = root.findall(".//issue")
    out: List[Dict[str, Any]] = []
    for idx, el in enumerate(issues[:_MAX_ENRICH_FINDINGS], 1):
        def _txt(tag: str) -> str:
            child = el.find(tag)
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
        detail = re.sub(r"<[^>]+>", " ", f"{_txt('issueDetail')} {_txt('issueBackground')} {_txt('vulnerabilityClassifications')}")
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
    return out


def _parse_nmap_xml(raw_bytes: bytes) -> List[Dict[str, Any]]:
    root = _safe_parse_xml(raw_bytes)
    out: List[Dict[str, Any]] = []
    idx = 0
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
            cves, cwes = _extract_ids(f"{tech} {extrainfo} {' '.join(cpes)} {scripts_txt}")
            idx += 1
            if idx > _MAX_ENRICH_FINDINGS:
                break
            title = f"Open {proto}/{port_id} {tech or svc_name}".strip()
            sev = "high" if cves else "info"
            out.append({
                "index": idx,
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
    return out


def _parse_sarif(obj: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    idx = 0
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
            idx += 1
            if idx > _MAX_ENRICH_FINDINGS:
                break
            rid = str(res.get("ruleId") or f"sarif-{idx}")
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
            # Numeric CVSS-like security-severity in GitHub CodeQL SARIF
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
                "index": idx,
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
    return out


def _parse_sbom(obj: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    idx = 0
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
            idx += 1
            if idx > _MAX_ENRICH_FINDINGS:
                break
            bom_ref = str(comp.get("bom-ref") or comp.get("purl") or name)
            purl = str(comp.get("purl") or "")
            cpe = str(comp.get("cpe") or "")
            tech = f"{name} {version}".strip()
            linked_v = vuln_by_ref.get(bom_ref, [])
            cves, cwes = _extract_ids(" ".join([tech, purl, cpe, " ".join(linked_v)]))
            out.append({
                "index": idx,
                "source_format": "sbom",
                "rule_id": purl or bom_ref,
                "title": f"SBOM component: {tech}",
                "severity": "high" if cves else "info",
                "target": purl or cpe or tech,
                "technology": tech,
                "cves": cves,
                "cwes": cwes,
                "detail": f"CycloneDX component {tech} ({purl or cpe})".strip()[:400],
            })
        return out

    # SPDX JSON
    for pkg in obj.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name") or "").strip()
        version = str(pkg.get("versionInfo") or "").strip()
        if not name:
            continue
        idx += 1
        if idx > _MAX_ENRICH_FINDINGS:
            break
        tech = f"{name} {version}".strip()
        refs = " ".join(
            str(r.get("referenceLocator") or "")
            for r in (pkg.get("externalRefs") or [])
            if isinstance(r, dict)
        )
        cves, cwes = _extract_ids(f"{tech} {refs}")
        out.append({
            "index": idx,
            "source_format": "sbom",
            "rule_id": str(pkg.get("SPDXID") or f"spdx-{idx}"),
            "title": f"SBOM package: {tech}",
            "severity": "high" if cves else "info",
            "target": refs.split()[0] if refs.strip() else tech,
            "technology": tech,
            "cves": cves,
            "cwes": cwes,
            "detail": f"SPDX package {tech} {refs}".strip()[:400],
        })
    return out


def _detect_and_parse(raw_bytes: bytes, fmt: str) -> Tuple[str, List[Dict[str, Any]]]:
    req_fmt = (fmt or "auto").strip().lower()
    if req_fmt not in _VALID_ENRICH_FORMATS:
        raise ValueError(f"Unsupported format {fmt!r}. Expected one of: {', '.join(_VALID_ENRICH_FORMATS)}.")

    stripped_bytes = raw_bytes.lstrip()
    if not stripped_bytes:
        raise ValueError("Empty input payload.")

    # XML formats (Burp / Nmap)
    if req_fmt in ("burp", "nmap") or (req_fmt == "auto" and stripped_bytes.startswith(b"<")):
        root = _safe_parse_xml(raw_bytes)
        tag = (root.tag or "").lower().split("}")[-1]
        if req_fmt == "burp" or (req_fmt == "auto" and (tag == "issues" or root.find(".//issue") is not None)):
            return "burp", _parse_burp_xml(raw_bytes)
        if req_fmt == "nmap" or (req_fmt == "auto" and tag == "nmaprun"):
            return "nmap", _parse_nmap_xml(raw_bytes)
        raise ValueError(f"Unrecognized XML root element <{root.tag}>; expected Burp <issues> or Nmap <nmaprun>.")

    text = raw_bytes.decode("utf-8", errors="replace").strip()

    # Try single JSON document first (SARIF, CycloneDX/SPDX SBOM, or single Nuclei JSON)
    try:
        parsed_json = json.loads(text)
    except json.JSONDecodeError:
        parsed_json = None

    if isinstance(parsed_json, dict):
        if req_fmt == "sarif" or (
            req_fmt == "auto"
            and ("runs" in parsed_json and ("version" in parsed_json or "$schema" in parsed_json))
        ):
            return "sarif", _parse_sarif(parsed_json)
        if req_fmt == "sbom" or (
            req_fmt == "auto"
            and (
                str(parsed_json.get("bomFormat") or "").lower() == "cyclonedx"
                or "spdxVersion" in parsed_json
                or ("components" in parsed_json and "specVersion" in parsed_json)
            )
        ):
            return "sbom", _parse_sbom(parsed_json)
        if req_fmt in ("nuclei", "auto") and (
            "template-id" in parsed_json or "templateID" in parsed_json or "matched-at" in parsed_json or "info" in parsed_json
        ):
            return "nuclei", _parse_nuclei(text)
        raise ValueError("Unrecognized JSON finding schema; expected SARIF 2.1.0, CycloneDX/SPDX SBOM, or Nuclei JSON.")

    if isinstance(parsed_json, list):
        if req_fmt in ("nuclei", "auto"):
            return "nuclei", _parse_nuclei(text)
        raise ValueError(f"JSON array payload is not valid for format={req_fmt!r}.")

    # Fallback: Nuclei JSONL (newline-delimited JSON objects)
    if req_fmt in ("nuclei", "auto"):
        try:
            items = _parse_nuclei(text)
            if items:
                return "nuclei", items
        except json.JSONDecodeError as exc:
            raise ValueError(f"Could not parse payload as Nuclei JSONL, SARIF, SBOM, Burp XML, or Nmap XML: {exc}") from exc

    raise ValueError(f"Could not parse payload for format={req_fmt!r}.")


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
    """Parse and enrich Nuclei/Burp/SARIF/Nmap/SBOM findings 100% offline with KEV/EPSS, H1, ATT&CK, OWASP & SigmaHQ."""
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

    detected_fmt, parsed = _detect_and_parse(raw_bytes, fmt)

    enriched: List[Dict[str, Any]] = []
    p_counts = {"P0-KEV": 0, "P1-HIGH": 0, "P2-MED": 0, "P3-INFO": 0}
    kev_matches = 0
    all_nuclei_cmds: List[str] = []
    policy_violations: List[Dict[str, Any]] = []

    for item in parsed:
        # 1) CVE intelligence (explicit CVEs + product/version lookup for Nmap/SBOM)
        cve_rows: List[Dict[str, Any]] = []
        seen_cves = set()
        for cid in item["cves"]:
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

        cve_intel: List[Dict[str, Any]] = []
        kev_active = False
        max_epss = 0.0
        max_cvss: Optional[float] = None
        finding_nuclei: List[str] = []
        cwes = list(item["cwes"])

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
            if c.get("cwe") and c["cwe"] not in cwes:
                cwes.append(str(c["cwe"]))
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

        # Effective severity & priority bucket
        eff_sev = item["severity"]
        for ci in cve_intel:
            csev = _norm_severity(ci.get("severity"))
            if _SEV_RANK.get(csev, 0) > _SEV_RANK.get(eff_sev, 0):
                eff_sev = csev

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

        # 2) H1 precedents + empirical bounty median
        search_q = " ".join(
            p for p in [item["title"], " ".join(item["cves"][:2]), " ".join(cwes[:2]), item.get("technology") or ""] if p
        ).strip()[:280]
        h1_hits = rt.search_engine.hybrid_search(
            search_q, scope="reports", mode="hybrid", limit=lim
        ).get("results", [])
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

        # 3) Framework & remediation lookups (ATT&CK, CWE, CAPEC, OWASP CheatSheets, SigmaHQ)
        def _tech_hit(src: str, q_str: str, k: int = 2) -> List[Dict[str, Any]]:
            if not q_str:
                return []
            try:
                res = rt.search_engine.hybrid_search(
                    q_str, scope="techniques", source=src, mode="hybrid", limit=k
                )
                return [
                    {
                        "id": x.get("id"),
                        "title": x.get("title"),
                        "topic": x.get("topic"),
                        "snippet": (x.get("snippet") or "")[:240],
                        "url": x.get("url"),
                    }
                    for x in res.get("results", [])
                ]
            except Exception:
                return []

        cwe_q = cwes[0] if cwes else search_q
        mitre_cwe = _tech_hit("MITRE-CWE", cwe_q, 2)
        mitre_attack = _tech_hit("MITRE-ATTACK", search_q, 2)
        mitre_capec = _tech_hit("MITRE-CAPEC", cwe_q, 1)
        owasp_fix = _tech_hit("OWASP-CheatSheets", search_q, 2)
        sigmahq = _tech_hit("SigmaHQ", search_q, 2)

        # 4) Bypass precedents (fast lightweight lookup when class is recognized)
        bypasses: List[Dict[str, Any]] = []
        cdef = class_of(item["title"])
        if cdef.id != "OTHER":
            try:
                bp = rt.execute(
                    "boresight_find_bypasses",
                    {"topic": cdef.name, "limit": 2, "excerpt_chars": 260},
                    caller="workflow",
                    record_audit=False,
                )["data"]
                bypasses = [
                    {"id": b["id"], "title": b["title"], "program": b.get("program"), "got_past": b.get("got_past", [])}
                    for b in (bp.get("results") or [])[:2]
                ]
            except Exception:
                bypasses = []

        rec = {
            **item,
            "effective_severity": eff_sev,
            "priority": priority,
            "kev_active": kev_active,
            "max_epss_percent": max_epss,
            "max_cvss": max_cvss,
            "cwes": _dedupe_str(cwes, 8),
            "cve_intelligence": cve_intel,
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

        # Evaluate fail-on CI policy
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
        "total_findings": len(enriched),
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
    lines = [
        f"# Boresight Offline Enrichment Report ({summary['format_detected'].upper()})",
        "",
        f"> Enriched {summary['total_findings']} findings 100% offline in {summary['elapsed_ms']} ms.",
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
        b_txt = f" | Est. Median Bounty: ${f['empirical_median_bounty_usd']:,}" if f["empirical_median_bounty_usd"] else ""
        lines.append(
            f"\n### [{f['priority']}] {f['title']}{kev_badge} ({f['effective_severity'].upper()}{b_txt})"
        )
        if f["target"]:
            lines.append(f"- **Target**: `{f['target']}` | **Rule**: `{f['rule_id']}`")
        if f["cve_intelligence"]:
            c_bits = ", ".join(
                f"`{c['id']}` (CVSS {c['cvss'] or 'n/a'}, EPSS {c['epss_percent'] or 0}%{' KEV' if c['in_cisa_kev'] else ''})"
                for c in f["cve_intelligence"][:3]
            )
            lines.append(f"- **CVE Intelligence**: {c_bits}")
        if f["h1_precedents"]:
            h_bits = "; ".join(f"#{h['id']} {h['title'][:64]}" for h in f["h1_precedents"][:2])
            lines.append(f"- **HackerOne Precedents**: {h_bits}")
        if f["mitre_attack"]:
            lines.append(f"- **MITRE ATT&CK**: {f['mitre_attack'][0]['title']}")
        if f["owasp_remediation"]:
            lines.append(f"- **OWASP Remediation**: {f['owasp_remediation'][0]['title']}")
        if f["sigmahq_detection"]:
            lines.append(f"- **SigmaHQ Detection**: {f['sigmahq_detection'][0]['title']}")

    if nuclei_cmds:
        lines.append("\n## Nuclei Verification Commands\n```bash")
        for cmd in nuclei_cmds[:15]:
            lines.append(cmd)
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
            "properties": {
                "boresight_priority": f["priority"],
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
