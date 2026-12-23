#!/usr/bin/env python3
"""10 / Offline Scanner Triage Bridge (Nuclei JSONL + Burp Suite XML + SARIF 2.1.0).

Ingests vulnerability scanner exports completely offline via `BoresightKB(readonly=True)`
and enriches every finding with:
  1. Matching HackerOne disclosed precedents (ID, program, severity, payout context)
  2. CISA KEV + FIRST EPSS priority scoring (exact CVE lookup or semantic CVE correlation)
  3. MITRE ATT&CK, MITRE CWE, and MITRE CAPEC mappings
  4. Authoritative OWASP CheatSheets remediation guidance
  5. SigmaHQ SIEM detection rules

Outputs both a crisp Markdown triage dossier and structured JSON (optional `--md-out` /
`--json-out`, zero files left behind when omitted).

Usage (from repository root):
    # Run built-in multi-scanner demo (Nuclei JSONL + Burp XML + SARIF 2.1.0):
    .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py

    # Enrich a real engagement export (auto-detects .jsonl, .xml, or .sarif/.json):
    .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py \
      --input ./scan_results.jsonl --md-out /tmp/triage_dossier.md --json-out /tmp/triage_dossier.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight import __version__
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "informational": 0}


@dataclass
class NormalizedFinding:
    scanner: str
    finding_id: str
    title: str
    severity: str
    target: str
    description: str
    cves: List[str]
    tags: List[str]


# ---------------- Built-in Realistic Sample Scanner Outputs ----------------

SAMPLE_NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "CVE-2021-41773",
                "host": "https://edge-gateway.example.internal",
                "matched-at": "https://edge-gateway.example.internal/icons/",
                "info": {
                    "name": "Apache HTTP Server 2.4.49 Path Normalization Vulnerability",
                    "severity": "high",
                    "description": "Detected vulnerable Apache HTTP Server 2.4.49 path normalization behavior.",
                    "tags": ["cve", "apache", "traversal", "kev"],
                    "classification": {"cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"]},
                },
            }
        ),
        json.dumps(
            {
                "template-id": "CVE-2021-43798",
                "host": "https://metrics.example.internal",
                "matched-at": "https://metrics.example.internal/public/plugins/",
                "info": {
                    "name": "Grafana 8.3.0 Directory Traversal Information Disclosure",
                    "severity": "high",
                    "description": "Grafana plugin asset endpoint fails to canonicalize relative path segments.",
                    "tags": ["cve", "grafana", "lfi"],
                    "classification": {"cve-id": ["CVE-2021-43798"], "cwe-id": ["CWE-22"]},
                },
            }
        ),
    ]
)

SAMPLE_BURP_XML = """<?xml version="1.0"?>
<issues burpVersion="2025.8" exportTime="2026-01-01 00:00:00 UTC">
  <issue>
    <serialNumber>1001</serialNumber>
    <name>Server-Side Request Forgery (SSRF) in Webhook Preview Fetcher</name>
    <host>https://app.example.internal</host>
    <path>/api/webhooks/preview</path>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueDetail>User-supplied callback URL is fetched server-side without enforcing IP allowlists or blocking HTTP redirects to cloud metadata endpoints.</issueDetail>
  </issue>
  <issue>
    <serialNumber>1002</serialNumber>
    <name>OAuth 2.0 Redirect URI Validation Bypass via Subdomain Prefix</name>
    <host>https://auth.example.internal</host>
    <path>/oauth/authorize</path>
    <severity>Medium</severity>
    <confidence>Firm</confidence>
    <issueDetail>Authorization endpoint validates redirect_uri using loose prefix matching, enabling authorization code leakage when chained with an open redirect.</issueDetail>
  </issue>
</issues>
"""

SAMPLE_SARIF_JSON = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "StaticAppSecScanner",
                        "rules": [
                            {
                                "id": "RULE-SQLI-ORDERBY",
                                "shortDescription": {
                                    "text": "Unparameterized SQL ORDER BY clause in REST analytics query"
                                },
                                "properties": {"tags": ["sqli", "CWE-89"]},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "RULE-SQLI-ORDERBY",
                        "level": "error",
                        "message": {
                            "text": "User-controlled sort_column query parameter concatenated into PostgreSQL ORDER BY clause."
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "services/analytics/query_builder.py"},
                                    "region": {"startLine": 118},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
)


# ---------------- Multi-Format Parsers (Stdlib Only) ----------------

def _extract_cves(*parts: str) -> List[str]:
    seen: List[str] = []
    for part in parts:
        for m in CVE_RE.findall(part or ""):
            cid = m.upper()
            if cid not in seen:
                seen.append(cid)
    return seen


def parse_nuclei_jsonl(text: str) -> List[NormalizedFinding]:
    out: List[NormalizedFinding] = []
    for idx, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        info = obj.get("info") or {}
        cls = info.get("classification") or {}
        raw_cves = cls.get("cve-id") or []
        if isinstance(raw_cves, str):
            raw_cves = [raw_cves]
        title = str(info.get("name") or obj.get("template-id") or f"Nuclei Finding #{idx}")
        desc = str(info.get("description") or "")
        tid = str(obj.get("template-id") or f"nuclei-{idx}")
        cves = _extract_cves(tid, title, desc, " ".join(str(c) for c in raw_cves))
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        out.append(
            NormalizedFinding(
                scanner="nuclei-jsonl",
                finding_id=tid,
                title=title,
                severity=str(info.get("severity") or "medium").lower(),
                target=str(obj.get("matched-at") or obj.get("host") or "unknown"),
                description=desc,
                cves=cves,
                tags=[str(t) for t in tags],
            )
        )
    return out


def parse_burp_xml(text: str) -> List[NormalizedFinding]:
    root = ET.fromstring(text)
    out: List[NormalizedFinding] = []
    for idx, issue in enumerate(root.findall(".//issue"), 1):
        serial = (issue.findtext("serialNumber") or f"burp-{idx}").strip()
        title = (issue.findtext("name") or f"Burp Issue #{idx}").strip()
        host = (issue.findtext("host") or "").strip()
        path = (issue.findtext("path") or "").strip()
        sev = (issue.findtext("severity") or "medium").strip().lower()
        detail = (issue.findtext("issueDetail") or issue.findtext("issueBackground") or "").strip()
        detail_clean = re.sub(r"<[^>]+>", " ", detail)
        detail_clean = " ".join(detail_clean.split())
        out.append(
            NormalizedFinding(
                scanner="burp-xml",
                finding_id=f"BURP-{serial}",
                title=title,
                severity=sev,
                target=f"{host}{path}" if host else (path or "unknown"),
                description=detail_clean,
                cves=_extract_cves(title, detail_clean),
                tags=["burp"],
            )
        )
    return out


def parse_sarif(text: str) -> List[NormalizedFinding]:
    doc = json.loads(text)
    out: List[NormalizedFinding] = []
    level_to_sev = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name") or "sarif")
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if rule.get("id"):
                rules_by_id[str(rule["id"])] = rule
        for idx, res in enumerate(run.get("results") or [], 1):
            rid = str(res.get("ruleId") or f"SARIF-{idx}")
            rule = rules_by_id.get(rid, {})
            short_desc = ((rule.get("shortDescription") or {}).get("text") or "").strip()
            msg = ((res.get("message") or {}).get("text") or "").strip()
            title = short_desc or msg[:90] or rid
            level = str(res.get("level") or "warning").lower()
            sev = level_to_sev.get(level, "medium")
            loc_str = "unknown"
            locs = res.get("locations") or []
            if locs:
                phys = (locs[0].get("physicalLocation") or {})
                uri = ((phys.get("artifactLocation") or {}).get("uri") or "unknown")
                line = (phys.get("region") or {}).get("startLine")
                loc_str = f"{uri}:{line}" if line else str(uri)
            props = rule.get("properties") or {}
            tags = [str(t) for t in (props.get("tags") or [])]
            out.append(
                NormalizedFinding(
                    scanner=f"sarif ({tool_name})",
                    finding_id=rid,
                    title=title,
                    severity=sev,
                    target=loc_str,
                    description=msg,
                    cves=_extract_cves(rid, title, msg, " ".join(tags)),
                    tags=tags,
                )
            )
    return out


def load_findings(input_path: Optional[Path], fmt: str) -> List[NormalizedFinding]:
    if input_path is None:
        return (
            parse_nuclei_jsonl(SAMPLE_NUCLEI_JSONL)
            + parse_burp_xml(SAMPLE_BURP_XML)
            + parse_sarif(SAMPLE_SARIF_JSON)
        )

    raw = input_path.read_text(encoding="utf-8")
    detected = fmt
    if detected == "auto":
        stripped = raw.lstrip()
        suffix = input_path.suffix.lower()
        if suffix == ".xml" or stripped.startswith("<"):
            detected = "burp"
        elif suffix == ".sarif":
            detected = "sarif"
        elif stripped.startswith("{"):
            try:
                parsed = json.loads(raw)
                detected = "sarif" if isinstance(parsed, dict) and "runs" in parsed else "nuclei"
            except json.JSONDecodeError:
                detected = "nuclei"
        else:
            detected = "nuclei"

    if detected == "nuclei":
        return parse_nuclei_jsonl(raw)
    if detected == "burp":
        return parse_burp_xml(raw)
    if detected == "sarif":
        return parse_sarif(raw)
    raise ValueError(f"Unsupported input format: {detected}")


# ---------------- BoresightKB Offline Enrichment ----------------

def _clip(text: str, max_len: int = 180) -> str:
    clean = " ".join((text or "").split())
    return (clean[:max_len] + "...") if len(clean) > max_len else clean


def _compute_priority(severity: str, kev: bool, epss_pct: Optional[float]) -> str:
    if kev or (epss_pct is not None and epss_pct >= 70.0):
        return "P0-IMMEDIATE (KEV / High-EPSS)"
    if severity in ("critical", "high") or (epss_pct is not None and epss_pct >= 25.0):
        return "P1-HIGH"
    if severity == "medium":
        return "P2-MEDIUM"
    return "P3-LOW"


def enrich_finding(kb: BoresightKB, f: NormalizedFinding, *, limit: int = 3) -> Dict[str, Any]:
    query = f"{f.title}. {f.description}".strip()[:360]

    # 1. HackerOne disclosed precedents
    h1_hits = kb.hybrid_search(query, scope="reports", mode="hybrid", alpha=0.55, limit=limit)["results"]
    bounties = [float(r["bounty_usd"]) for r in h1_hits if r.get("bounty_usd")]
    median_bounty = int(sorted(bounties)[len(bounties) // 2]) if bounties else None

    # 2. CISA KEV + FIRST EPSS priority via exact CVE lookup or semantic CVE correlation
    cve_intel: List[Dict[str, Any]] = []
    any_kev = False
    max_epss: Optional[float] = None

    for cid in f.cves:
        try:
            detail = kb.get_cve(cid)
        except Exception:
            detail = None
        if detail and detail.get("id"):
            is_kev = bool(detail.get("exploited_in_the_wild"))
            epss_pct = detail.get("exploit_likelihood_percent")
            any_kev = any_kev or is_kev
            if epss_pct is not None:
                max_epss = max(max_epss or 0.0, float(epss_pct))
            cve_intel.append(
                {
                    "cve_id": detail["id"],
                    "name": detail.get("name"),
                    "severity": detail.get("severity"),
                    "cvss": detail.get("cvss"),
                    "kev": is_kev,
                    "ransomware": bool(detail.get("used_by_ransomware")),
                    "epss_percent": epss_pct,
                    "weakness": detail.get("weakness"),
                    "has_nuclei_check": bool(detail.get("has_check")),
                    "fix": _clip(detail.get("fix") or "", 180),
                }
            )

    if not cve_intel:
        sem_cves = kb.hybrid_search(query, scope="cves", mode="hybrid", alpha=0.55, limit=2)["results"]
        for c in sem_cves:
            is_kev = bool(c.get("kev"))
            epss_raw = c.get("epss")
            epss_pct = round(float(epss_raw) * 100.0, 2) if epss_raw is not None else None
            cve_intel.append(
                {
                    "cve_id": c["id"],
                    "name": c.get("title"),
                    "severity": c.get("severity"),
                    "cvss": c.get("cvss"),
                    "kev": is_kev,
                    "ransomware": False,
                    "epss_percent": epss_pct,
                    "weakness": None,
                    "has_nuclei_check": bool(c.get("has_check")),
                    "fix": "",
                    "match_type": "semantic-related",
                }
            )

    # 3. MITRE ATT&CK / CWE / CAPEC + OWASP CheatSheets + SigmaHQ
    weakness_hints = " ".join(
        str(c["weakness"]) for c in cve_intel if c.get("weakness")
    )
    tag_hints = " ".join(f.tags[:4])

    def _lateral(source: str, q_suffix: str, n: int = 2) -> List[Dict[str, Any]]:
        q_text = " ".join(p for p in (f.title, weakness_hints, tag_hints, q_suffix) if p)
        res = kb.hybrid_search(
            q_text,
            scope="techniques",
            source=source,
            mode="hybrid",
            alpha=0.55,
            limit=n,
        )["results"]
        return [
            {
                "id": item["id"],
                "title": item["title"],
                "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
                "url": item.get("url"),
                "snippet": _clip(item.get("snippet") or "", 170),
            }
            for item in res
        ]

    attack = _lateral("MITRE-ATTACK", "exploitation technique", 2)
    cwe = _lateral("MITRE-CWE", "weakness", 2)
    capec = _lateral("MITRE-CAPEC", "attack pattern", 2)
    owasp = _lateral("OWASP-CheatSheets", "prevention remediation", 2)
    sigma = _lateral("SigmaHQ", "detection alert", 2)

    priority = _compute_priority(f.severity, any_kev, max_epss)

    return {
        "scanner": f.scanner,
        "finding_id": f.finding_id,
        "title": f.title,
        "severity": f.severity,
        "priority": priority,
        "target": f.target,
        "cves_declared": f.cves,
        "kev_active": any_kev,
        "max_epss_percent": max_epss,
        "cve_intelligence": cve_intel,
        "empirical_median_bounty_usd": median_bounty,
        "h1_precedents": [
            {
                "id": r["id"],
                "program": r.get("program") or "unknown",
                "severity": r.get("severity") or "n/a",
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": r["title"],
            }
            for r in h1_hits
        ],
        "mitre_attack": attack,
        "mitre_cwe": cwe,
        "mitre_capec": capec,
        "owasp_remediation": owasp,
        "sigmahq_detection": sigma,
    }


def render_markdown(dossier: Dict[str, Any]) -> str:
    s = dossier["summary"]
    lines: List[str] = [
        "# Boresight Offline Scanner Triage Dossier",
        "",
        f"> Generated 100% offline (`BoresightKB`, `readonly=True`) | Version `{dossier['version']}` | {dossier['generated_at']}",
        "",
        "## Executive Summary",
        "",
        f"- **Findings Enriched**: {s['total_findings']} across `{', '.join(s['scanners'])}`",
        f"- **P0 Immediate (CISA KEV / High EPSS)**: {s['p0_immediate']}",
        f"- **P1 High**: {s['p1_high']} | **P2 Medium**: {s['p2_medium']} | **P3 Low**: {s['p3_low']}",
        "",
        "| Priority | Scanner | ID | Target | KEV / EPSS | Top H1 Precedent | Top OWASP Guide |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in dossier["findings"]:
        kev_str = "KEV" if item["kev_active"] else "-"
        epss_str = f"{item['max_epss_percent']:.1f}%" if item["max_epss_percent"] is not None else "-"
        top_h1 = f"#{item['h1_precedents'][0]['id']}" if item["h1_precedents"] else "-"
        top_owasp = item["owasp_remediation"][0]["title"][:34] if item["owasp_remediation"] else "-"
        lines.append(
            f"| `{item['priority'].split()[0]}` | `{item['scanner']}` | `{item['finding_id']}` "
            f"| `{item['target'][:34]}` | {kev_str} / {epss_str} | {top_h1} | {top_owasp} |"
        )
    lines.append("")

    for idx, item in enumerate(dossier["findings"], 1):
        lines.append(f"## {idx}. [{item['priority']}] {item['title']}")
        lines.append(
            f"- **Source**: `{item['scanner']}` (`{item['finding_id']}`) | **Severity**: `{item['severity']}` | **Target**: `{item['target']}`"
        )
        if item["empirical_median_bounty_usd"] is not None:
            lines.append(f"- **Empirical H1 Median Bounty**: `${item['empirical_median_bounty_usd']:,}`")

        if item["cve_intelligence"]:
            lines.append("- **CISA KEV & FIRST EPSS Intelligence**:")
            for c in item["cve_intelligence"]:
                tag = "ACTIVE KEV" if c["kev"] else "non-KEV"
                epss = f"{c['epss_percent']:.1f}%" if c["epss_percent"] is not None else "n/a"
                cvss = c["cvss"] if c["cvss"] is not None else "n/a"
                lines.append(
                    f"  - `{c['cve_id']}` ({tag}, CVSS {cvss}, EPSS {epss}): {c.get('name') or 'n/a'}"
                )

        if item["h1_precedents"]:
            lines.append("- **HackerOne Disclosed Precedents**:")
            for r in item["h1_precedents"]:
                bounty = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
                lines.append(
                    f"  - **#{r['id']}** [{r['program']} | {r['severity']} | {bounty}] {r['title']} (rrf={r['rrf_score']:.4f})"
                )

        if item["mitre_attack"]:
            lines.append(f"- **MITRE ATT&CK**: {item['mitre_attack'][0]['title']}")
        if item["mitre_cwe"]:
            lines.append(f"- **MITRE CWE**: {item['mitre_cwe'][0]['title']}")
        if item["mitre_capec"]:
            lines.append(f"- **MITRE CAPEC**: {item['mitre_capec'][0]['title']}")
        if item["owasp_remediation"]:
            lines.append(f"- **OWASP CheatSheets Remediation**: {item['owasp_remediation'][0]['title']}")
        if item["sigmahq_detection"]:
            lines.append(f"- **SigmaHQ Detection Rule**: {item['sigmahq_detection'][0]['title']}")
        lines.append("")

    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Enrich Nuclei JSONL, Burp Suite XML, or SARIF 2.1.0 findings offline via BoresightKB."
    )
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument("--input", type=Path, default=None, help="Scanner export file (.jsonl, .xml, .sarif/.json)")
    p.add_argument(
        "--format",
        choices=["auto", "nuclei", "burp", "sarif"],
        default="auto",
        help="Input parser mode (default: auto-detect)",
    )
    p.add_argument("--limit", type=int, default=3, help="H1 precedents per finding (default: 3)")
    p.add_argument("--md-out", type=Path, default=None, help="Optional Markdown dossier output path")
    p.add_argument("--json-out", type=Path, default=None, help="Optional JSON dossier output path")
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    raw_findings = load_findings(args.input, args.format)
    if not raw_findings:
        print("No findings parsed from input.")
        return 0

    with BoresightKB(args.db, readonly=True) as kb:
        enriched = [enrich_finding(kb, f, limit=args.limit) for f in raw_findings]

    # Sort highest urgency first (KEV -> EPSS -> severity)
    enriched.sort(
        key=lambda x: (
            1 if x["kev_active"] else 0,
            x["max_epss_percent"] or -1.0,
            SEV_RANK.get(x["severity"], 0),
        ),
        reverse=True,
    )

    dossier: Dict[str, Any] = {
        "tool": "Boresight Scanner Triage Bridge",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offline": True,
        "summary": {
            "total_findings": len(enriched),
            "scanners": sorted({item["scanner"] for item in enriched}),
            "p0_immediate": sum(1 for x in enriched if x["priority"].startswith("P0")),
            "p1_high": sum(1 for x in enriched if x["priority"].startswith("P1")),
            "p2_medium": sum(1 for x in enriched if x["priority"].startswith("P2")),
            "p3_low": sum(1 for x in enriched if x["priority"].startswith("P3")),
        },
        "findings": enriched,
    }

    md_text = render_markdown(dossier)
    print(md_text)

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md_text, encoding="utf-8")
        print(f"Wrote Markdown triage dossier -> {args.md_out}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(dossier, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote JSON triage dossier     -> {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
