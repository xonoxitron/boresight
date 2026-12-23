#!/usr/bin/env python3
"""10 / Zero-Server Interoperability Bridge for the `xonoxitron` Ecosystem.

Demonstrates how a single offline `BoresightKB(readonly=True)` instance feeds all
three peer/downstream `xonoxitron` open-source security repositories without an
HTTP server or cloud API:

  1. `xonoxitron/metamorph` -> Prior-art & KEV variant JSON bundle
     (CISA KEV + EPSS CVEs, defense bypass classes, lateral technique references,
     duplicate-cluster precedents, and historically chained vulnerability classes)
  2. `xonoxitron/bounty-report-studio` -> Pre-filled disclosure draft Markdown
     (empirical H1 payout benchmarks, duplicate collision radar, CWE & CVSS 3.1
     baseline, OWASP CheatSheets fix, and OWASP WSTG verification checklist)
  3. `xonoxitron/ebpf-sentinel` -> ATT&CK + SigmaHQ detection-as-code YAML bundle
     (MITRE ATT&CK techniques, SigmaHQ rules, GTFOBins post-exploitation signals,
     and Linux eBPF sensor watchpoints for runtime kernel telemetry)

Usage (from repository root):
    .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py
    .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py \
      --program Shopify --vuln-class SSRF --tech "apache 2.4.49" \
      --scenario "SSRF in webhook PDF renderer reaching cloud metadata endpoint" \
      --out-dir /tmp/boresight-ecosystem-export
"""

from __future__ import annotations

import argparse
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight import __version__
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"

ATTACK_TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CWE_ID_RE = re.compile(r"\bCWE-\d+\b", re.I)


def _clip(text: str, n: int = 180) -> str:
    clean = " ".join((text or "").split())
    return (clean[:n] + "...") if len(clean) > n else clean


def _yaml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    return f'"{escaped}"'


def build_metamorph_payload(
    kb: BoresightKB,
    *,
    scenario: str,
    vuln_class: str,
    protection: str,
    technologies: List[str],
    limit: int,
) -> Dict[str, Any]:
    """Build prior-art & KEV variant JSON consumed by `xonoxitron/metamorph`."""
    h1_hits = kb.hybrid_search(scenario, scope="reports", mode="hybrid", alpha=0.55, limit=limit)["results"]
    bypasses = kb.find_bypasses(protection=protection, blocked_by=scenario, limit=limit, excerpt_chars=260)
    playbook = kb.get_testing_playbook(vuln_class, limit=2, excerpt_chars=240)
    cve_audit = kb.find_cves(technologies, limit=limit) if technologies else {"results": []}

    kev_variants: List[Dict[str, Any]] = []
    for grp in cve_audit.get("results") or []:
        for c in grp.get("cves") or []:
            kev_variants.append(
                {
                    "technology": grp["technology"],
                    "cve_id": c["id"],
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
        hits = kb.hybrid_search(scenario, scope="techniques", source=src, mode="hybrid", limit=2)["results"]
        lateral_refs[src] = [
            {
                "id": h["id"],
                "title": h["title"],
                "rrf_score": round(float(h.get("rrf_score") or 0.0), 4),
                "url": h.get("url"),
            }
            for h in hits
        ]

    return {
        "schema": "xonoxitron.metamorph.prior-art.v1",
        "source_engine": f"boresight/{__version__}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scenario": scenario,
        "vuln_class": vuln_class,
        "prior_art_reports": [
            {
                "report_id": r["id"],
                "program": r.get("program"),
                "severity": r.get("severity"),
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": r["title"],
            }
            for r in h1_hits
        ],
        "kev_and_cve_variants": kev_variants,
        "defense_bypass_precedents": [
            {
                "report_id": b["id"],
                "program": b.get("program"),
                "got_past": b.get("got_past") or [],
                "title": b.get("title"),
            }
            for b in (bypasses.get("results") or [])
        ],
        "often_chained_with": (playbook.get("often_chained_with") or [])[:5],
        "lateral_references": lateral_refs,
    }


def build_bounty_report_studio_draft(
    kb: BoresightKB,
    *,
    scenario: str,
    program: str,
    vuln_class: str,
    limit: int,
) -> str:
    """Build a pre-filled disclosure Markdown draft for `xonoxitron/bounty-report-studio`."""
    h1_hits = kb.hybrid_search(scenario, scope="reports", mode="hybrid", alpha=0.55, limit=limit)["results"]
    prog_hist = kb.get_program_history(program, limit=5)
    cwe_hits = kb.hybrid_search(f"{vuln_class} {scenario}", scope="techniques", source="MITRE-CWE", limit=2)["results"]
    owasp_fix = kb.hybrid_search(
        f"{vuln_class} prevention remediation allowlist", scope="techniques", source="OWASP-CheatSheets", limit=2
    )["results"]
    wstg_qa = kb.hybrid_search(
        f"testing for {vuln_class} {scenario}", scope="techniques", source="OWASP-WSTG", limit=2
    )["results"]

    bounties = [float(r["bounty_usd"]) for r in h1_hits if r.get("bounty_usd")]
    median_bounty = int(sorted(bounties)[len(bounties) // 2]) if bounties else None
    max_bounty = int(max(bounties)) if bounties else None

    cwe_label = cwe_hits[0]["title"] if cwe_hits else vuln_class
    cwe_codes = CWE_ID_RE.findall(cwe_label)
    cwe_code = cwe_codes[0].upper() if cwe_codes else "CWE-918"

    lines: List[str] = [
        f"# [DRAFT] {scenario}",
        "",
        "<!-- Pre-filled offline by Boresight for xonoxitron/bounty-report-studio -->",
        "",
        "| Field | Pre-Filled Value |",
        "| :--- | :--- |",
        f"| **Target Program** | `{prog_hist.get('program') or program}` ({prog_hist.get('total_reports', 0)} disclosed reports, `${int(prog_hist.get('bounties_usd') or 0):,}` historic total) |",
        f"| **Vulnerability Class** | `{vuln_class}` |",
        f"| **Primary CWE** | `{cwe_code}` ({cwe_label}) |",
        "| **Estimated CVSS v3.1** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N` (7.7 High - adjust to verified scope) |",
        f"| **Empirical Precedent Payout** | Median: `{f'${median_bounty:,}' if median_bounty else 'n/a'}` · Max: `{f'${max_bounty:,}' if max_bounty else 'n/a'}` |",
        "",
        "## 1. Summary",
        f"{scenario}. Complete affected asset URL, tenant scope, and minimal non-destructive verification evidence prior to submission.",
        "",
        "## 2. Duplicate & Prior-Art Collision Radar (Check Before Submitting)",
    ]
    for r in h1_hits:
        b = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
        lines.append(
            f"- **#{r['id']}** [{r.get('program') or 'unknown'} | {r.get('severity') or 'n/a'} | {b}] "
            f"{r['title']} (rrf={float(r.get('rrf_score') or 0):.4f})"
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
    for item in owasp_fix:
        lines.append(f"- **{item['title']}**")
        if item.get("url"):
            lines.append(f"  - Reference: {item['url']}")
        lines.append(f"  - Guidance: {_clip(item.get('snippet') or '', 200)}")

    lines.extend(["", "## 5. Regression Verification Plan (OWASP WSTG)"])
    for item in wstg_qa:
        lines.append(f"- **{item['title']}**: {_clip(item.get('snippet') or '', 180)}")

    return "\n".join(lines) + "\n"


def build_ebpf_sentinel_yaml(
    kb: BoresightKB,
    *,
    scenario: str,
    vuln_class: str,
    limit: int,
) -> str:
    """Build ATT&CK + SigmaHQ detection-as-code YAML for `xonoxitron/ebpf-sentinel`."""
    attack_hits = kb.hybrid_search(
        f"{scenario} cloud metadata credential access", scope="techniques", source="MITRE-ATTACK", limit=limit
    )["results"]
    sigma_hits = kb.hybrid_search(
        f"{vuln_class} {scenario} web request alert", scope="techniques", source="SigmaHQ", limit=limit
    )["results"]
    gtfo_hits = kb.hybrid_search(
        "reverse shell network outbound file read", scope="techniques", source="GTFOBins", limit=2
    )["results"]

    tids: List[str] = []
    for item in attack_hits:
        for tid in ATTACK_TID_RE.findall(item.get("title") or ""):
            if tid not in tids:
                tids.append(tid)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: List[str] = [
        "schema: xonoxitron.ebpf-sentinel.detection-bundle.v1",
        f"generated_by: boresight/{__version__}",
        "offline: true",
        f"generated_at: {_yaml_quote(ts)}",
        f"scenario: {_yaml_quote(scenario)}",
        f"vuln_class: {_yaml_quote(vuln_class)}",
        "kernel_sensors:",
        "  - hook: tracepoint/syscalls/sys_enter_connect",
        "    watch: outbound_metadata_and_rfc1918_egress",
        "    description: \"Alert when web application workers initiate unexpected egress sockets to link-local metadata ranges.\"",
        "  - hook: tracepoint/sched/sched_process_exec",
        "    watch: unexpected_child_process_from_web_worker",
        "    description: \"Alert when HTTP/PDF/worker processes spawn interactive interpreters or network utilities.\"",
        "mitre_attack_techniques:",
    ]
    for item in attack_hits:
        found = ATTACK_TID_RE.findall(item.get("title") or "")
        tid = found[0] if found else "UNMAPPED"
        lines.append(f"  - technique_id: {_yaml_quote(tid)}")
        lines.append(f"    title: {_yaml_quote(item['title'])}")
        lines.append(f"    rrf_score: {float(item.get('rrf_score') or 0.0):.4f}")
        if item.get("url"):
            lines.append(f"    reference: {_yaml_quote(str(item['url']))}")

    lines.append("sigmahq_rules:")
    for item in sigma_hits:
        lines.append(f"  - boresight_tech_id: {item['id']}")
        lines.append(f"    title: {_yaml_quote(item['title'])}")
        lines.append(f"    rrf_score: {float(item.get('rrf_score') or 0.0):.4f}")
        if item.get("url"):
            lines.append(f"    reference: {_yaml_quote(str(item['url']))}")

    lines.append("gtfobins_exec_watch:")
    for item in gtfo_hits:
        lines.append(f"  - boresight_tech_id: {item['id']}")
        lines.append(f"    title: {_yaml_quote(item['title'])}")

    lines.append(f"attack_ids_summary: [{', '.join(_yaml_quote(t) for t in tids)}]")
    return "\n".join(lines) + "\n"


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Generate offline interoperability bundles for metamorph, bounty-report-studio, and ebpf-sentinel."
    )
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument(
        "--scenario",
        default="SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
        help="Security finding / threat scenario",
    )
    p.add_argument("--program", default="Shopify", help="Target program for H1 context (default: Shopify)")
    p.add_argument("--vuln-class", default="SSRF", help="Vulnerability class (default: SSRF)")
    p.add_argument("--protection", default="ssrf", help="Defense category for bypass lookup (default: ssrf)")
    p.add_argument(
        "--tech",
        nargs="*",
        default=["apache 2.4.49", "grafana 8.3.0"],
        help="Stack technologies for KEV/CVE variant correlation",
    )
    p.add_argument("--limit", type=int, default=3, help="Max items per section (default: 3)")
    p.add_argument("--out-dir", type=Path, default=None, help="Optional directory to write all 3 output artifacts")
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        metamorph_json = build_metamorph_payload(
            kb,
            scenario=args.scenario,
            vuln_class=args.vuln_class,
            protection=args.protection,
            technologies=list(args.tech),
            limit=args.limit,
        )
        studio_md = build_bounty_report_studio_draft(
            kb,
            scenario=args.scenario,
            program=args.program,
            vuln_class=args.vuln_class,
            limit=args.limit,
        )
        sentinel_yaml = build_ebpf_sentinel_yaml(
            kb,
            scenario=args.scenario,
            vuln_class=args.vuln_class,
            limit=args.limit,
        )

    print("=" * 78)
    print("  1. xonoxitron/metamorph -> Prior-Art & KEV Variant JSON")
    print("=" * 78)
    print(json.dumps(metamorph_json, indent=2, ensure_ascii=False))

    print("\n" + "=" * 78)
    print("  2. xonoxitron/bounty-report-studio -> Pre-Filled Disclosure Draft Markdown")
    print("=" * 78)
    print(studio_md)

    print("=" * 78)
    print("  3. xonoxitron/ebpf-sentinel -> ATT&CK + SigmaHQ Detection-as-Code YAML")
    print("=" * 78)
    print(sentinel_yaml)

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        p_meta = args.out_dir / "metamorph_intel.json"
        p_studio = args.out_dir / "bounty_report_draft.md"
        p_ebpf = args.out_dir / "ebpf_sentinel_rules.yaml"
        p_meta.write_text(json.dumps(metamorph_json, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        p_studio.write_text(studio_md, encoding="utf-8")
        p_ebpf.write_text(sentinel_yaml, encoding="utf-8")
        print(f"[OK] Wrote ecosystem artifacts to {args.out_dir}:")
        print(f"  - {p_meta.name} ({p_meta.stat().st_size:,} B)")
        print(f"  - {p_studio.name} ({p_studio.stat().st_size:,} B)")
        print(f"  - {p_ebpf.name} ({p_ebpf.stat().st_size:,} B)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
