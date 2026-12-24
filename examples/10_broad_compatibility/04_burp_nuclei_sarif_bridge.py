#!/usr/bin/env python3
"""10 / Offline Scanner Triage Bridge (Nuclei JSONL + Burp Suite XML + SARIF 2.1.0 + Nmap + SBOM).

Ingests vulnerability scanner & SBOM exports completely offline via
`BoresightKB(readonly=True).enrich_findings()` (zero raw `xml.etree.ElementTree`,
strict `defusedxml` XXE/DTD/ENTITY blocking) and enriches every finding with:
  1. Matching HackerOne disclosed precedents (ID, program, severity, payout context)
  2. CISA KEV + FIRST EPSS priority scoring (exact CVE lookup or semantic CVE correlation)
  3. MITRE ATT&CK, MITRE CWE, and MITRE CAPEC mappings
  4. Authoritative OWASP CheatSheets remediation guidance
  5. SigmaHQ SIEM detection rules & optional SARIF 2.1.0 + CI `--fail-on` policy gating

Outputs both a crisp Markdown triage dossier and structured JSON (optional `--md-out`,
`--json-out`, `--sarif-out`; zero files left behind when omitted).

Usage (from repository root):
    # Run built-in multi-scanner demo (Nuclei JSONL + Burp XML + SARIF 2.1.0):
    .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py

    # Enrich a real engagement export (auto-detects nuclei, burp, sarif, nmap, or sbom):
    .venv/bin/python examples/10_broad_compatibility/04_burp_nuclei_sarif_bridge.py \
      --input ./scan_results.jsonl --md-out /tmp/triage_dossier.md --json-out /tmp/triage_dossier.json
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from boresight import __version__
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"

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


def _validate_xml_safe(raw: str) -> None:
    """Explicitly pre-validate XML inputs with defusedxml (zero raw xml.etree.ElementTree)."""
    if not raw.lstrip().startswith("<"):
        return
    try:
        DefusedET.fromstring(
            raw.encode("utf-8"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as exc:
        raise ValueError(f"Rejected unsafe XML payload (XXE protection): {exc}") from exc


def _merge_enrichment_batches(batches: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge one or more `kb.enrich_findings()` payloads into a single dossier."""
    priority_rank = {"P0-KEV": 0, "P1-HIGH": 1, "P2-MED": 2, "P3-INFO": 3}
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    all_findings: List[Dict[str, Any]] = []
    formats: List[str] = []
    policy_passed = True
    policy_violations: List[Dict[str, Any]] = []
    sarif_runs: List[Dict[str, Any]] = []

    for batch in batches:
        fmt = str(batch.get("format") or "unknown")
        if fmt not in formats:
            formats.append(fmt)
        all_findings.extend(batch.get("findings") or [])
        summary = batch.get("summary") or {}
        if summary.get("policy_passed") is False:
            policy_passed = False
        policy_violations.extend(batch.get("policy_violations") or [])
        sarif = batch.get("sarif") or {}
        sarif_runs.extend(sarif.get("runs") or [])

    all_findings.sort(
        key=lambda x: (
            priority_rank.get(str(x.get("priority") or "P3-INFO"), 3),
            -(float(x.get("epss_percent") or -1.0)),
            -sev_rank.get(str(x.get("severity") or "info").lower(), 0),
        )
    )

    summary_out = {
        "total_findings": len(all_findings),
        "formats": formats,
        "p0_kev": sum(1 for x in all_findings if x.get("priority") == "P0-KEV"),
        "p1_high": sum(1 for x in all_findings if x.get("priority") == "P1-HIGH"),
        "p2_med": sum(1 for x in all_findings if x.get("priority") == "P2-MED"),
        "p3_info": sum(1 for x in all_findings if x.get("priority") == "P3-INFO"),
        "policy_passed": policy_passed,
    }

    return {
        "tool": "Boresight Scanner Triage Bridge",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offline": True,
        "summary": summary_out,
        "policy_violations": policy_violations,
        "findings": all_findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": sarif_runs,
        },
    }


def render_markdown(dossier: Dict[str, Any]) -> str:
    s = dossier["summary"]
    lines: List[str] = [
        "# Boresight Offline Scanner Triage Dossier",
        "",
        f"> Generated 100% offline (`BoresightKB.enrich_findings`, `readonly=True`) | Version `{dossier['version']}` | {dossier['generated_at']}",
        "",
        "## Executive Summary",
        "",
        f"- **Findings Enriched**: {s['total_findings']} across `{', '.join(s['formats'])}`",
        f"- **P0 KEV**: {s['p0_kev']} | **P1 High**: {s['p1_high']} | **P2 Medium**: {s['p2_med']} | **P3 Info**: {s['p3_info']}",
        f"- **Policy Gate**: `{'PASS' if s['policy_passed'] else 'FAIL'}`",
        "",
        "| Priority | Scanner | ID | Target | KEV / EPSS | Top H1 Precedent | Top OWASP Guide |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in dossier["findings"]:
        kev_str = "KEV" if item.get("kev") else "-"
        epss_val = item.get("epss_percent")
        epss_str = f"{float(epss_val):.1f}%" if epss_val is not None else "-"
        h1_list = item.get("h1_precedents") or []
        top_h1 = f"#{h1_list[0]['id']}" if h1_list else "-"
        owasp_list = item.get("owasp_fixes") or item.get("owasp_remediation") or []
        top_owasp = str(owasp_list[0].get("title") or "-")[:34] if owasp_list else "-"
        lines.append(
            f"| `{item.get('priority', 'P3-INFO')}` | `{item.get('scanner', 'scanner')}` "
            f"| `{item.get('id', 'n/a')}` | `{str(item.get('target') or 'unknown')[:34]}` "
            f"| {kev_str} / {epss_str} | {top_h1} | {top_owasp} |"
        )
    lines.append("")

    for idx, item in enumerate(dossier["findings"], 1):
        lines.append(f"## {idx}. [{item.get('priority', 'P3-INFO')}] {item.get('title', 'Untitled Finding')}")
        lines.append(
            f"- **Source**: `{item.get('scanner', 'scanner')}` (`{item.get('id', 'n/a')}`) | "
            f"**Severity**: `{item.get('severity', 'info')}` | **Target**: `{item.get('target', 'unknown')}`"
        )
        if item.get("est_median_bounty_usd"):
            lines.append(f"- **Empirical H1 Median Bounty**: `${int(item['est_median_bounty_usd']):,}`")
        cves = item.get("cves") or []
        if cves:
            lines.append(
                f"- **CVEs**: {', '.join(f'`{c}`' for c in cves)} | "
                f"**KEV**: `{bool(item.get('kev'))}` | **EPSS**: `{item.get('epss_percent')}%`"
            )
        for r in (item.get("h1_precedents") or [])[:3]:
            bounty = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
            lines.append(
                f"  - **#{r['id']}** [{r.get('program') or 'unknown'} | {r.get('severity') or 'n/a'} | {bounty}] {r.get('title', '')}"
            )
        if item.get("attack_techniques"):
            lines.append(f"- **MITRE ATT&CK**: {item['attack_techniques'][0].get('title', '')}")
        if item.get("owasp_fixes"):
            lines.append(f"- **OWASP CheatSheets Remediation**: {item['owasp_fixes'][0].get('title', '')}")
        if item.get("sigma_rules"):
            lines.append(f"- **SigmaHQ Detection Rule**: {item['sigma_rules'][0].get('title', '')}")
        lines.append("")

    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Enrich Nuclei JSONL, Burp Suite XML, SARIF 2.1.0, Nmap XML, or SBOM findings offline via BoresightKB."
    )
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument("--input", type=Path, default=None, help="Scanner/SBOM export file (.jsonl, .xml, .sarif, .json)")
    p.add_argument(
        "--format",
        choices=["auto", "nuclei", "burp", "sarif", "nmap", "sbom"],
        default="auto",
        help="Input parser mode (default: auto-detect)",
    )
    p.add_argument(
        "--fail-on",
        choices=["none", "kev", "critical", "high", "medium", "low"],
        default="none",
        help="CI policy threshold (returns exit code 2 when violated)",
    )
    p.add_argument("--limit", type=int, default=3, help="H1 precedents per finding (1..10, default: 3)")
    p.add_argument("--md-out", type=Path, default=None, help="Optional Markdown dossier output path")
    p.add_argument("--json-out", type=Path, default=None, help="Optional JSON dossier output path")
    p.add_argument("--sarif-out", type=Path, default=None, help="Optional SARIF 2.1.0 output path")
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    limit = max(1, min(10, int(args.limit)))

    with BoresightKB(args.db, readonly=True) as kb:
        if args.input is None:
            batches = [
                kb.enrich_findings(SAMPLE_NUCLEI_JSONL, fmt="nuclei", fail_on=args.fail_on, limit=limit),
                kb.enrich_findings(SAMPLE_BURP_XML, fmt="burp", fail_on=args.fail_on, limit=limit),
                kb.enrich_findings(SAMPLE_SARIF_JSON, fmt="sarif", fail_on=args.fail_on, limit=limit),
            ]
        else:
            raw = args.input.read_text(encoding="utf-8")
            _validate_xml_safe(raw)
            batches = [
                kb.enrich_findings(raw, fmt=args.format, fail_on=args.fail_on, limit=limit),
            ]

    dossier = _merge_enrichment_batches(batches)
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

    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(
            json.dumps(dossier["sarif"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Wrote SARIF 2.1.0 report      -> {args.sarif_out}")

    if args.fail_on != "none" and not dossier["summary"]["policy_passed"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
