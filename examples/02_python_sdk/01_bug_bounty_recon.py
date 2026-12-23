#!/usr/bin/env python3
"""01 — Bug Bounty Target Reconnaissance Dossier (Python SDK).

Builds a comprehensive, offline pre-hunt dossier for a target bug bounty program:
  1. Program disclosure history, total bounties, closure profile & rejection traps
  2. Over-represented vs. under-represented vulnerability classes
  3. Chaos subdomain attack surface filtering (with explicit scope reminder)
  4. Feature-specific test plan ranked by frequency & statistical lift
  5. Top reproduction-scored playbooks with HTTP requests & write-up excerpts

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/01_bug_bounty_recon.py
    .venv/bin/python examples/02_python_sdk/01_bug_bounty_recon.py --program GitLab --feature "project import" --topic SSRF
    .venv/bin/python examples/02_python_sdk/01_bug_bounty_recon.py --program Nextcloud --contains cloud --topic XSS
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


def section(title: str) -> None:
    print(f"\n{'=' * 78}\n  {title}\n{'=' * 78}")


def fmt_money(val: float | int | None) -> str:
    return f"${int(round(val)):,}" if val else "n/a"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build an offline target program reconnaissance dossier.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument("--program", default="Shopify", help="Target HackerOne program (default: Shopify)")
    p.add_argument("--contains", default="api", help="Substring filter for Chaos subdomains (default: api)")
    p.add_argument("--feature", default="webhook URL configuration", help="Feature to build a test plan for")
    p.add_argument("--topic", default="SSRF", help="Vulnerability class for reproduction playbook (default: SSRF)")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        # 1. Program history & statistical profile
        hist = kb.get_program_history(args.program, limit=5)
        prog = hist["program"]
        section(f"1. Program Intelligence Profile — {prog}")
        print(f"  Disclosed reports : {hist['total_reports']:,}")
        print(f"  Recorded bounties : {fmt_money(hist['bounties_usd'])}")
        print(f"  Known subdomains  : {hist['known_subdomains']:,}")

        print("\n  Top Vulnerability Classes:")
        for c in hist["by_class"][:8]:
            pct = (c["reports"] / max(1, hist["total_reports"])) * 100.0
            print(f"    - {c['vuln_class']:<30} {c['reports']:>4} reports ({pct:4.1f}%)")

        print("\n  Closure Outcomes:")
        print("    " + ", ".join(f"{o['status']}: {o['reports']}" for o in hist["closed_as"]))

        if hist["often_rejected"]:
            print("\n  High Informative / N/A Rejection Traps (verify impact carefully!):")
            for r in hist["often_rejected"]:
                rate = (r["informative_or_na"] / max(1, r["of"])) * 100.0
                print(f"    - {r['vuln_class']}: {r['informative_or_na']}/{r['of']} ({rate:.0f}%) closed informative/N/A")

        print("\n  Class Distribution vs. Global HackerOne Baseline:")
        print(f"    Over-represented here  : {', '.join(hist['more_than_usual']) or '(none >= 1.6x baseline)'}")
        print(f"    Rarely disclosed here  : {', '.join(hist['rarely_disclosed_here']) or '(none <= 0.35x baseline)'}")

        if hist["best_paid"]:
            print("\n  Highest-Paying Disclosed Reports:")
            for r in hist["best_paid"][:5]:
                print(
                    f"    - #{r['id']:<8} {fmt_money(r['bounty_usd']):>8} | "
                    f"{(r['severity'] or 'n/a'):<8} | {r['vuln_class']:<20} | {r['title'][:52]}"
                )

        # 2. Chaos attack surface
        section(f"2. Chaos Attack Surface — {prog} (contains='{args.contains}')")
        if hist["known_subdomains"] > 0:
            surf = kb.get_attack_surface(prog, contains=args.contains, limit=15)
            roots_str = ", ".join(f"{d['domain']} ({d['subdomains']:,})" for d in surf["root_domains"][:6])
            print(f"  Total known subdomains : {surf['total_subdomains']:,}")
            print(f"  Root domains           : {roots_str}")
            print(f"  Matching '{args.contains}'         : {surf['matched']:,} host(s) (showing up to 15)")
            for h in surf["hosts"]:
                print(f"    - {h}")
            print(f"\n  [!] in_scope_guaranteed={surf['in_scope_guaranteed']}: confirm {prog}'s scope policy before testing.")
        else:
            print(f"  No Chaos subdomains stored locally for {prog}.")

        # 3. Feature test plan
        section(f"3. Feature Test Plan — '{args.feature}' on {prog}")
        plan = kb.plan_tests(args.feature, program=prog, limit=5)
        if plan.get("note"):
            print(f"  Note: {plan['note']}")
        print(f"  Matched historical reports: {plan.get('total_reports', 0)}")
        for i, cls in enumerate(plan.get("classes", []), 1):
            print(
                f"\n  {i}. {cls['vuln_class']} — {cls['reports']} reports "
                f"({cls['share']}% share, {cls['vs_usual']}x lift vs. usual)"
            )
            if cls["weaknesses"]:
                print("     Weaknesses     : " + ", ".join(f"{w['name']} ({w['reports']})" for w in cls["weaknesses"]))
            if cls["payload_topics"]:
                print("     Payload topics : " + ", ".join(cls["payload_topics"]))
            for ex in cls["examples"][:2]:
                print(
                    f"     Example        : #{ex['id']} [{ex['program']} | {ex['severity'] or 'n/a'} | "
                    f"{fmt_money(ex['bounty_usd'])}] {ex['title'][:60]}"
                )

        # 4. Reproduction-scored testing playbook
        section(f"4. Reproduction Playbook — {args.topic} on {prog}")
        pb = kb.get_testing_playbook(args.topic, program=prog, limit=3, excerpt_chars=500)
        print(f"  Topic: {pb['topic']} ({pb['total_reports']} disclosed reports matching filter)")
        if pb["often_chained_with"]:
            chains = ", ".join(f"{c['vuln_class']} ({c['reports_mentioning_both']})" for c in pb["often_chained_with"][:5])
            print(f"  Often chained with: {chains}")
        for ex in pb["examples"]:
            print(f"\n  ## #{ex['id']} — {ex['title']}")
            print(
                f"     Program: {ex['program']} | Severity: {ex['severity'] or 'n/a'} | "
                f"Bounty: {fmt_money(ex['bounty_usd'])} | Votes: {ex['votes']}"
            )
            if ex["requests_seen"]:
                print(f"     HTTP requests seen: {' ; '.join(ex['requests_seen'][:2])}")
            excerpt = ex["writeup_excerpt"].replace("\n", " ")[:320]
            print(f"     How found: {excerpt}...")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
