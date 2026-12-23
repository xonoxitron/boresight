#!/usr/bin/env python3
"""08 — Headless CI/CD Security & Finding Triage Gate (JSON + SARIF 2.1.0).

Runs completely offline with zero HTTP server — ideal for GitHub Actions, GitLab CI,
Jenkins, or air-gapped build runners:
  1. Audits declared software dependencies (`--tech` or `--manifest`) against
     CISA KEV, FIRST EPSS, CVSS severity, Nuclei checks, and Exploit-DB
  2. Triages draft security findings against 15,316 disclosed HackerOne precedents,
     MITRE CWE taxonomy, and OWASP CheatSheets remediation guidance
  3. Emits machine-readable JSON + standards-compliant **SARIF 2.1.0**
  4. Enforces configurable CI exit codes (`0` = pass/audit, `2` = policy breach)

Copy-paste run commands (from repository root):
    # Audit mode (exits 0 while printing full CI policy evaluation + JSON/SARIF):
    .venv/bin/python examples/02_python_sdk/08_ci_security_gate.py \
      --json-out /tmp/boresight_ci_gate.json \
      --sarif-out /tmp/boresight_ci_gate.sarif

    # Strict CI enforcement mode (exits 2 if any CISA KEV or high-EPSS CVE matches):
    .venv/bin/python examples/02_python_sdk/08_ci_security_gate.py --fail-on kev

    # Clean stack pass check (exits 0 even with --fail-on high):
    .venv/bin/python examples/02_python_sdk/08_ci_security_gate.py --tech "nonexistent-internal-lib 1.0.0" --fail-on high
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight import __version__
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEV_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_TECHNOLOGIES = ["apache 2.4.49", "grafana 8.3.0", "openssl"]
DEFAULT_FINDINGS = [
    {
        "id": "APP-001",
        "title": "SSRF in webhook preview allows querying internal AWS metadata",
        "file": "services/webhooks/fetcher.py",
        "line": 84,
        "severity": "high",
    },
    {
        "id": "APP-002",
        "title": "OAuth redirect_uri host check bypassed with URL parser differential",
        "file": "services/auth/oauth_callback.py",
        "line": 142,
        "severity": "medium",
    },
]


def sarif_level(severity: str | None, *, is_kev: bool = False) -> str:
    s = (severity or "medium").lower()
    if is_kev or s in ("critical", "high"):
        return "error"
    if s == "medium":
        return "warning"
    return "note"


def evaluate_stack_and_findings(
    kb: BoresightKB,
    technologies: List[str],
    findings: List[Dict[str, Any]],
    *,
    fail_on: str,
    epss_threshold_pct: float,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    cve_audit = kb.find_cves(technologies, limit=4) if technologies else {"results": []}

    cve_items: List[Dict[str, Any]] = []
    policy_violations: List[Dict[str, Any]] = []
    sarif_rules: Dict[str, Dict[str, Any]] = {}
    sarif_results: List[Dict[str, Any]] = []

    for group in cve_audit["results"]:
        tech = group["technology"]
        for c in group["cves"]:
            sev = (c.get("severity") or "medium").lower()
            is_kev = bool(c.get("exploited_in_the_wild"))
            epss_pct = c.get("exploit_likelihood_percent")
            fit = c.get("version_fit") or "unknown"

            # Flag policy violations based on configured CI threshold
            reasons: List[str] = []
            if fail_on == "kev" and is_kev:
                reasons.append("CISA KEV actively exploited")
            elif fail_on in ("critical", "high", "medium", "low"):
                if SEV_ORDER.get(sev, 0) >= SEV_ORDER[fail_on]:
                    reasons.append(f"severity={sev} >= {fail_on}")
                if is_kev:
                    reasons.append("CISA KEV actively exploited")
            if epss_pct is not None and float(epss_pct) >= epss_threshold_pct and fail_on != "none":
                reasons.append(f"EPSS={epss_pct}% >= {epss_threshold_pct}%")

            item = {
                "technology": tech,
                "cve_id": c["id"],
                "name": c.get("name"),
                "severity": sev,
                "cvss": c.get("cvss"),
                "kev": is_kev,
                "ransomware": bool(c.get("used_by_ransomware")),
                "epss_percent": epss_pct,
                "version_fit": fit,
                "nuclei_cmd": c.get("run"),
                "policy_breach_reasons": reasons,
            }
            cve_items.append(item)
            if reasons:
                policy_violations.append({"type": "cve", "id": c["id"], "technology": tech, "reasons": reasons})

            rule_id = c["id"]
            if rule_id not in sarif_rules:
                sarif_rules[rule_id] = {
                    "id": rule_id,
                    "name": f"BoresightCVE/{rule_id}",
                    "shortDescription": {"text": c.get("name") or rule_id},
                    "fullDescription": {
                        "text": f"Detected potential CVE {rule_id} for `{tech}` "
                        f"(CVSS {c.get('cvss') or 'n/a'}, KEV={is_kev}, EPSS={epss_pct}%)."
                    },
                    "properties": {
                        "tags": ["security", "cve"] + (["cisa-kev"] if is_kev else []),
                        "security-severity": str(c.get("cvss") or 7.0),
                    },
                }

            sarif_results.append({
                "ruleId": rule_id,
                "level": sarif_level(sev, is_kev=is_kev),
                "message": {
                    "text": (
                        f"[{tech}] {rule_id}: {c.get('name') or 'Known vulnerability'} "
                        f"(severity={sev}, CVSS={c.get('cvss') or 'n/a'}, KEV={is_kev}, "
                        f"EPSS={epss_pct}%, version_fit={fit})."
                        + (f" Verify with: `{c['run']}`" if c.get("run") else "")
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "dependencies.manifest"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "technology": tech,
                    "kev": is_kev,
                    "epss_percent": epss_pct,
                    "nuclei_cmd": c.get("run"),
                },
            })

    # Triage draft application security findings against H1 + CWE + OWASP CheatSheets
    triaged_findings: List[Dict[str, Any]] = []
    for f in findings:
        title = str(f.get("title") or "")
        fid = str(f.get("id") or "FINDING")
        sev = str(f.get("severity") or "medium").lower()
        fpath = str(f.get("file") or "unknown")
        fline = int(f.get("line") or 1)

        h1 = kb.hybrid_search(title, scope="reports", mode="hybrid", alpha=0.55, limit=3)["results"]
        cwe = kb.hybrid_search(title, scope="techniques", source="MITRE-CWE", mode="hybrid", limit=1)["results"]
        owasp = kb.hybrid_search(title, scope="techniques", source="OWASP-CheatSheets", mode="hybrid", limit=1)["results"]

        bounties = [float(r["bounty_usd"]) for r in h1 if r.get("bounty_usd")]
        median_bounty = int(sorted(bounties)[len(bounties) // 2]) if bounties else None
        top_cwe = cwe[0]["title"] if cwe else None
        top_owasp = owasp[0]["title"] if owasp else None

        reasons = []
        if fail_on in ("critical", "high", "medium", "low") and SEV_ORDER.get(sev, 0) >= SEV_ORDER[fail_on]:
            reasons.append(f"finding severity={sev} >= {fail_on}")
        if reasons:
            policy_violations.append({"type": "finding", "id": fid, "title": title, "reasons": reasons})

        triaged = {
            "id": fid,
            "title": title,
            "file": fpath,
            "line": fline,
            "severity": sev,
            "mitre_cwe_match": top_cwe,
            "owasp_remediation": top_owasp,
            "empirical_median_bounty_usd": median_bounty,
            "nearest_h1_reports": [
                {"id": r["id"], "program": r.get("program"), "severity": r.get("severity"), "title": r["title"]}
                for r in h1
            ],
            "policy_breach_reasons": reasons,
        }
        triaged_findings.append(triaged)

        rule_id = f"BORESIGHT-TRIAGE-{fid}"
        sarif_rules[rule_id] = {
            "id": rule_id,
            "name": fid,
            "shortDescription": {"text": title},
            "help": {
                "text": (
                    f"CWE: {top_cwe or 'n/a'} | OWASP Remediation: {top_owasp or 'n/a'} | "
                    f"Precedents: {', '.join('#' + str(r['id']) for r in h1)}"
                )
            },
        }
        sarif_results.append({
            "ruleId": rule_id,
            "level": sarif_level(sev),
            "message": {
                "text": (
                    f"{title}. Nearest H1 precedents: {', '.join('#' + str(r['id']) for r in h1) or 'none'}. "
                    f"Remediation guide: {top_owasp or 'n/a'}."
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": fpath},
                        "region": {"startLine": fline},
                    }
                }
            ],
            "properties": {
                "mitre_cwe": top_cwe,
                "owasp_cheatsheet": top_owasp,
                "empirical_median_bounty_usd": median_bounty,
            },
        })

    kev_count = sum(1 for c in cve_items if c["kev"])
    high_epss_count = sum(1 for c in cve_items if c["epss_percent"] is not None and c["epss_percent"] >= epss_threshold_pct)
    gate_passed = len(policy_violations) == 0

    report = {
        "tool": "Boresight CI Security Gate",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "offline": True,
        "policy": {
            "fail_on": fail_on,
            "epss_threshold_percent": epss_threshold_pct,
        },
        "summary": {
            "passed": gate_passed,
            "technologies_audited": len(technologies),
            "cves_flagged": len(cve_items),
            "cisa_kev_count": kev_count,
            "high_epss_count": high_epss_count,
            "findings_triaged": len(triaged_findings),
            "policy_violations": len(policy_violations),
        },
        "policy_violations": policy_violations,
        "cves": cve_items,
        "findings": triaged_findings,
    }

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Boresight",
                        "version": __version__,
                        "informationUri": "https://local.boresight/offline",
                        "rules": list(sarif_rules.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return report, sarif


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Headless offline CI/CD CVE & finding triage gate (JSON + SARIF 2.1.0).")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument("--manifest", type=Path, default=None, help="Optional JSON file with {technologies: [...], findings: [...]}")
    p.add_argument("--tech", nargs="*", default=None, help="Technologies to audit (overrides default sample stack)")
    p.add_argument(
        "--fail-on",
        choices=["none", "kev", "critical", "high", "medium", "low"],
        default="none",
        help="CI gate policy threshold (default: none = audit mode exiting 0; pass 'kev'/'high' in CI to exit 2 on breach)",
    )
    p.add_argument("--epss-threshold", type=float, default=50.0, help="EPSS %% breach threshold when --fail-on != none")
    p.add_argument("--json-out", type=Path, default=Path("/tmp/boresight_ci_gate.json"), help="Output path for JSON report")
    p.add_argument("--sarif-out", type=Path, default=Path("/tmp/boresight_ci_gate.sarif"), help="Output path for SARIF 2.1.0")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    if args.manifest:
        raw = json.loads(args.manifest.read_text(encoding="utf-8"))
        technologies = list(raw.get("technologies") or [])
        findings = list(raw.get("findings") or [])
    else:
        technologies = args.tech if args.tech is not None else DEFAULT_TECHNOLOGIES
        findings = DEFAULT_FINDINGS if args.tech is None else []

    with BoresightKB(args.db, readonly=True) as kb:
        report, sarif = evaluate_stack_and_findings(
            kb,
            technologies,
            findings,
            fail_on=args.fail_on,
            epss_threshold_pct=args.epss_threshold,
        )

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
    args.sarif_out.write_text(json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    s = report["summary"]
    print("=" * 78)
    print(f"  BORESIGHT HEADLESS CI SECURITY GATE (fail-on={args.fail_on}, offline=True)")
    print("=" * 78)
    print(
        f"  Status           : {'PASS' if s['passed'] else 'FAIL'} "
        f"(violations={s['policy_violations']})"
    )
    print(
        f"  Stack CVEs       : {s['cves_flagged']} flagged | "
        f"{s['cisa_kev_count']} CISA KEV | {s['high_epss_count']} EPSS >= {args.epss_threshold:.0f}%"
    )
    print(f"  Triaged Findings : {s['findings_triaged']}")

    if report["cves"]:
        print("\n  Top Stack CVE Findings:")
        for c in report["cves"][:6]:
            kev = "KEV" if c["kev"] else "   "
            epss = f"{c['epss_percent']:5.1f}%" if c["epss_percent"] is not None else "  n/a "
            print(f"    - [{kev}] {c['cve_id']:<15} ({c['severity']:<8} EPSS {epss}) {c['technology']} — {(c['name'] or '')[:42]}")

    if report["findings"]:
        print("\n  Triaged Application Findings:")
        for f in report["findings"]:
            refs = ", ".join(f"#{r['id']}" for r in f["nearest_h1_reports"])
            print(f"    - [{f['id']}] ({f['severity']}) {f['title']}")
            print(f"      Precedents : {refs} | OWASP: {f['owasp_remediation'] or 'n/a'}")

    print(f"\n  Artifacts written:")
    print(f"    JSON  : {args.json_out} ({args.json_out.stat().st_size:,} bytes)")
    print(f"    SARIF : {args.sarif_out} ({args.sarif_out.stat().st_size:,} bytes, {len(sarif['runs'][0]['results'])} results)")
    if args.fail_on == "none" and s["cisa_kev_count"] > 0:
        print("  Tip: Pass `--fail-on kev` (or `--fail-on high`) in CI to enforce exit code 2 on breaches.")

    return 0 if s["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
