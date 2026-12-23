#!/usr/bin/env python3
"""05 — Technology Stack CVE Audit (CISA KEV + FIRST EPSS + Nuclei + Exploit-DB).

Audits a detected software / service inventory completely offline against:
  1. Boresight's CVE store (`kb.find_cves`) with CISA KEV active-exploitation flags,
     ransomware markers, FIRST EPSS 30-day exploitation probability, and version fit
  2. Deep single-CVE inspection (`kb.get_cve`) including remediation guidance,
     references, and embedded ProjectDiscovery Nuclei YAML confirmation templates
  3. Cross-referenced `Exploit-DB` entries via source-scoped hybrid vector search

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/05_cve_stack_audit.py
    .venv/bin/python examples/02_python_sdk/05_cve_stack_audit.py --tech "apache 2.4.49" "grafana 8.3.0" confluence openssl
    .venv/bin/python examples/02_python_sdk/05_cve_stack_audit.py --only-exploited --min-severity high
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
DEFAULT_STACK = ["apache 2.4.49", "grafana 8.3.0", "confluence", "openssl"]


def section(title: str) -> None:
    print(f"\n{'=' * 80}\n  {title}\n{'=' * 80}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Audit a detected tech stack against KEV, EPSS, Nuclei & Exploit-DB.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument("--tech", nargs="+", default=DEFAULT_STACK, help="Technologies / versions to audit")
    p.add_argument("--only-exploited", action="store_true", help="Only return CISA KEV actively exploited CVEs")
    p.add_argument("--min-severity", choices=["low", "medium", "high", "critical"], default=None)
    p.add_argument("--limit", type=int, default=4, help="Max CVEs per technology (default: 4)")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        section(f"1. Offline Stack CVE Audit ({len(args.tech)} technologies)")
        audit = kb.find_cves(
            args.tech,
            only_exploited=args.only_exploited,
            min_severity=args.min_severity,
            limit=args.limit,
        )

        top_priority_cve: str | None = None
        top_priority_score = -1.0
        total_kev = 0
        total_checks = 0
        all_matched_cves: List[dict] = []

        for group in audit["results"]:
            print(
                f"\n  >>> {group['technology']} "
                f"(found={group['found']}, skipped_unaffected={group['skipped_as_unaffected']}, "
                f"registered_map={group['registered_for_product']:,})"
            )
            if not group["cves"]:
                print(f"      {group.get('note') or 'No matching checkable CVEs.'}")
            for c in group["cves"]:
                all_matched_cves.append(c)
                if c["exploited_in_the_wild"]:
                    total_kev += 1
                if c["has_check"]:
                    total_checks += 1

                # Priority score favors CISA KEV + Nuclei check + EPSS + CVSS
                prio = (
                    (100.0 if c["exploited_in_the_wild"] else 0.0)
                    + (20.0 if c["has_check"] else 0.0)
                    + float(c["exploit_likelihood_percent"] or 0.0)
                    + float(c["cvss"] or 0.0)
                )
                if prio > top_priority_score and c["has_check"]:
                    top_priority_score = prio
                    top_priority_cve = c["id"]

                flags = []
                if c["exploited_in_the_wild"]:
                    flags.append("CISA-KEV")
                if c["used_by_ransomware"]:
                    flags.append("RANSOMWARE")
                if c["exploit_likelihood_percent"] is not None:
                    flags.append(f"EPSS={c['exploit_likelihood_percent']}%")
                if c["version_fit"] and c["version_fit"] != "no version given":
                    flags.append(f"fit={c['version_fit']}")
                flag_str = " | ".join(flags) or "standard"
                print(
                    f"      - {c['id']:<15} [{(c['severity'] or 'n/a'):<8} CVSS {str(c['cvss'] or 'n/a'):<4}] "
                    f"{flag_str}"
                )
                print(f"        {c['name'] or '(no title)'}")
                if c["run"]:
                    print(f"        Nuclei : {c['run']} (verified={c['check_verified']})")

            if group["without_check"]:
                sample = ", ".join(k["id"] for k in group["without_check"][:4])
                print(f"      Additional CVEs without Nuclei check ({group['registered_for_product']:,} total): {sample}")

        print(
            f"\n  Summary: {len(all_matched_cves)} prioritized CVEs | "
            f"{total_kev} CISA KEV actively exploited | {total_checks} with ready Nuclei checks"
        )

        # 2. Deep-dive into the highest-priority CVE with an embedded Nuclei YAML check
        if top_priority_cve:
            section(f"2. Deep CVE Inspection & Embedded Nuclei Check ({top_priority_cve})")
            detail = kb.get_cve(top_priority_cve)
            print(f"  ID          : {detail['id']} — {detail.get('name')}")
            print(
                f"  Severity    : {detail.get('severity')} | CVSS {detail.get('cvss')} | "
                f"Weakness: {detail.get('weakness') or 'n/a'}"
            )
            print(
                f"  Exploited   : KEV={detail.get('exploited_in_the_wild')} "
                f"(listed {detail.get('listed_as_exploited_on') or 'n/a'}) | "
                f"EPSS={detail.get('exploit_likelihood_percent')}% "
                f"(percentile {detail.get('more_likely_than_percent_of_cves')}%)"
            )
            if detail.get("fix"):
                print(f"  Remediation : {str(detail['fix'])[:240]}")
            if detail.get("how_to_confirm"):
                print(f"  Confirm     : {detail['how_to_confirm']}")
            if detail.get("run"):
                print(f"  Command     : {detail['run']}")
            if detail.get("check_template"):
                yaml_lines = detail["check_template"].splitlines()[:18]
                print("\n  Embedded Nuclei YAML Preview:")
                for ln in yaml_lines:
                    print(f"    {ln}")
                print("    ...")

        # 3. Exploit-DB cross-reference across audited technologies
        section("3. Exploit-DB Cross-Reference (Source-Scoped Hybrid Search)")
        for tech in args.tech:
            edb = kb.hybrid_search(
                f"{tech} exploit remote code execution path traversal",
                scope="techniques",
                source="Exploit-DB",
                mode="hybrid",
                limit=2,
            )
            print(f"  [{tech:<16}] ({edb['elapsed_ms']} ms)")
            if not edb["results"]:
                print("    (no Exploit-DB hits)")
            for h in edb["results"]:
                print(f"    - {h['title'][:72]} (rrf={h['rrf_score']:.4f})")
                print(f"      URL: {h.get('url') or 'n/a'}")

        print("\n[!] Reminder: Version matches are leads, not proof. Confirm safely inside authorized scope.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
