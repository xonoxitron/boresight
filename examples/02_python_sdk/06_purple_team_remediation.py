#!/usr/bin/env python3
"""06 — End-to-End Red-to-Blue Purple-Team Remediation & Detection Dossier (Python SDK).

Connects offensive exploitation reality directly to defensive engineering,
verification testing, and SIEM detection in one offline pass:
  1. Red Precedent (HackerOne)        -> disclosed reports, playbook & defense bypasses
  2. Threat Modeling (MITRE-ATTACK)   -> adversary tactic/technique & mitigations
  3. Taxonomy (MITRE-CWE & CAPEC)     -> canonical root cause & attack patterns
  4. Remediation (OWASP-CheatSheets)  -> secure-coding defense guidance
  5. QA Verification (OWASP-WSTG)     -> structured security testing procedures
  6. SIEM Detection (SigmaHQ)         -> concrete detection rules & log sources

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/06_purple_team_remediation.py
    .venv/bin/python examples/02_python_sdk/06_purple_team_remediation.py --vuln "SQL injection in GraphQL filter" --topic "SQL Injection"
    .venv/bin/python examples/02_python_sdk/06_purple_team_remediation.py --vuln "JWT signature bypass" --topic AUTH --out /tmp/purple_brief.md
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import List

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generate an end-to-end Red-to-Blue purple-team dossier offline.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument(
        "--vuln",
        default="SSRF accessing cloud instance metadata IMDSv1 via redirect bypass",
        help="Vulnerability scenario to analyze end-to-end",
    )
    p.add_argument("--topic", default="SSRF", help="Vulnerability class for H1 playbook lookup (default: SSRF)")
    p.add_argument("--protection", default="ssrf", help="Optional defense category for bypass lookup (default: ssrf)")
    p.add_argument("--limit", type=int, default=3, help="Items per pillar (default: 3)")
    p.add_argument("--out", type=Path, default=None, help="Optional Markdown file path to save the dossier")
    return p.parse_args()


def clip(text: str, n: int = 240) -> str:
    clean = " ".join((text or "").split())
    return (clean[:n] + "...") if len(clean) > n else clean


def main() -> int:
    args = parse_args()
    md: List[str] = [
        f"# Purple-Team Red-to-Blue Dossier: {args.vuln}",
        "",
        f"> Generated 100% offline from `{args.db.name}` (`BoresightKB`, `readonly=True`).",
        "",
    ]

    with BoresightKB(args.db, readonly=True) as kb:
        # Stage 1: Red Precedent (HackerOne Disclosures + Bypasses)
        h1_hits = kb.hybrid_search(args.vuln, scope="reports", mode="hybrid", alpha=0.55, limit=args.limit)
        bypasses = kb.find_bypasses(protection=args.protection, blocked_by=args.vuln, limit=2, excerpt_chars=300)

        md.append("## 1. Red-Team Precedent (Disclosed HackerOne Reports)")
        for h in h1_hits["results"]:
            bounty = f"${int(h['bounty_usd']):,}" if h.get("bounty_usd") else "n/a"
            md.append(
                f"- **#{h['id']}** [{h.get('program') or 'unknown'} | {h.get('severity') or 'n/a'} | {bounty}] "
                f"{h['title']} (rrf={h['rrf_score']:.4f})"
            )
            if h.get("snippet"):
                md.append(f"  > {clip(h['snippet'], 200)}")

        if bypasses.get("results"):
            md.append("\n### Known Defense Bypass Patterns")
            for b in bypasses["results"]:
                md.append(
                    f"- **#{b['id']}** ({b['program']}) — Got past: `{', '.join(b['got_past'])}` — {b['title']}"
                )
                if b.get("payloads"):
                    md.append(f"  - Payload sample: `{clip(b['payloads'][0], 110)}`")
        md.append("")

        # Stages 2-6: Authoritative Threat Modeling, Taxonomy, Remediation, Verification & Detection
        pillars = [
            ("2. Threat Modeling (MITRE ATT&CK)", "MITRE-ATTACK", f"{args.vuln} cloud metadata credential access"),
            ("3a. Root Cause Taxonomy (MITRE CWE)", "MITRE-CWE", f"{args.topic} {args.vuln} improper validation"),
            ("3b. Attack Patterns (MITRE CAPEC)", "MITRE-CAPEC", f"{args.topic} {args.vuln} request forgery"),
            ("4. Blue-Team Remediation (OWASP CheatSheets)", "OWASP-CheatSheets", f"{args.topic} prevention allowlist defense"),
            ("5. Verification & QA Testing (OWASP WSTG)", "OWASP-WSTG", f"testing for {args.topic} {args.vuln}"),
            ("6. SOC / SIEM Detection Rules (SigmaHQ)", "SigmaHQ", f"{args.topic} web attack metadata curl suspicious request"),
        ]

        for heading, source, q in pillars:
            res = kb.hybrid_search(q, scope="techniques", source=source, mode="hybrid", alpha=0.55, limit=args.limit)
            md.append(f"## {heading}")
            md.append(f"_Source: `{source}` | Mode: `{res['effective_mode']}` | {res['elapsed_ms']} ms_\n")
            if not res["results"]:
                md.append("- _(No matching entries for this query)_\n")
                continue
            for item in res["results"]:
                md.append(f"- **{item['title']}** (rrf={item['rrf_score']:.4f})")
                if item.get("url"):
                    md.append(f"  - Reference: {item['url']}")
                md.append(f"  > {clip(item.get('snippet', ''), 240)}")
            md.append("")

        # Bonus: Chained vulnerability classes to monitor alongside this bug
        pb = kb.get_testing_playbook(args.topic, limit=2, excerpt_chars=300)
        if pb.get("often_chained_with"):
            chains = ", ".join(
                f"{c['vuln_class']} ({c['reports_mentioning_both']} reports)"
                for c in pb["often_chained_with"][:5]
            )
            md.append("## 7. Escalation & Chaining Radar")
            md.append(f"- Historically chained with `{pb['topic']}`: {chains}")
            md.append("")

    report_text = "\n".join(md)
    print(report_text)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report_text, encoding="utf-8")
        print(f"\nSaved purple-team dossier to: {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
