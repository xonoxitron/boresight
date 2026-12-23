#!/usr/bin/env python3
"""03 — Similar Reports, Duplicate Graphs & Fix-Regression Bypass Chains (Python SDK).

Explores Boresight's vector-similarity and cross-report graph capabilities:
  1. Int8 cosine nearest-neighbor reports via `kb.similar_reports(report_id)`
  2. Duplicate-cluster traversal (`original_report_id` -> parent & child dupes)
  3. Fix-regression bypass chains (`report_refs` -> `bypasses_earlier` / `later_bypassed_by`)
  4. Corpus-wide vulnerability class co-occurrence chains (`kb.attack_chains()`)

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/03_similar_reports_and_chains.py
    .venv/bin/python examples/02_python_sdk/03_similar_reports_and_chains.py --report-id 341876 --dup-id 347782 --bypass-id 510152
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
    print(f"\n{'=' * 80}\n  {title}\n{'=' * 80}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Inspect cosine similar reports, duplicate clusters, and fix-regression chains.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument("--report-id", type=int, default=341876, help="Seed report ID for Int8 cosine nearest neighbors")
    p.add_argument("--dup-id", type=int, default=347782, help="Report ID with a disclosed duplicate cluster")
    p.add_argument("--bypass-id", type=int, default=510152, help="Report ID in a fix-regression bypass chain")
    p.add_argument("--limit", type=int, default=6, help="Number of nearest neighbors to display")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        # 1. Cosine nearest-neighbor reports (384-dim Int8 vector matrix)
        section(f"1. Int8 Cosine Nearest-Neighbor Reports for #{args.report_id}")
        sim = kb.similar_reports(args.report_id, limit=args.limit)
        print(f"  Seed Report : #{sim['report_id']} — {sim['title']} ({sim['program']})")
        print(f"  Method      : {sim['method']}\n")
        for i, n in enumerate(sim["neighbors"], 1):
            score = f"{n['similarity']:.4f}" if n.get("similarity") is not None else "n/a"
            bounty = f"${int(n['bounty_usd']):,}" if n.get("bounty_usd") else "n/a"
            print(
                f"  {i}. cos={score} | #{n['id']:<8} [{(n.get('program') or '')[:16]:<16} | "
                f"{(n.get('severity') or 'n/a'):<8} | {bounty:>7}] {n['title'][:48]}"
            )

        # 2. Duplicate-graph traversal (`original_report_id`)
        section(f"2. Duplicate Graph Traversal (`original_report_id`) — Seed #{args.dup_id}")
        dup_stats = kb.db.fetchone(
            "SELECT COUNT(*) AS dup_rows, COUNT(DISTINCT original_report_id) AS parents "
            "FROM reports WHERE original_report_id IS NOT NULL"
        )
        print(f"  Corpus duplicate links: {dup_stats['dup_rows']} reports pointing to {dup_stats['parents']} originals\n")

        dup_view = kb.similar_reports(args.dup_id, limit=3)
        print(f"  Inspecting #{dup_view['report_id']} — {dup_view['title']} ({dup_view['program']}):")
        if dup_view["duplicate_cluster"]:
            for d in dup_view["duplicate_cluster"]:
                print(f"    [{d['relation']:<9}] #{d['id']:<8} ({d.get('severity') or 'n/a':<8}) {d['title']}")
        else:
            print("    (No linked duplicates in this report's cluster)")

        # Also inspect from the child-report direction (duplicate -> original_report_id)
        if dup_view["duplicate_cluster"]:
            child_id = dup_view["duplicate_cluster"][0]["id"]
            child = kb.get_report(child_id, max_chars=500)
            print(
                f"\n  Reverse lookup from child #{child['id']}: "
                f"status={child['status']}, original_report_id=#{child['original_report_id']}"
            )

        # 3. Fix-regression bypass chains (`report_refs`)
        section(f"3. Fix-Regression Bypass Chains (`report_refs`) — Seed #{args.bypass_id}")
        ref_count = kb.db.fetchone("SELECT COUNT(*) AS n FROM report_refs")["n"]
        print(f"  Total indexed earlier-fix bypass links: {ref_count}\n")

        for rid in (args.bypass_id, 662287, 1363672):
            rep = kb.get_report(rid, max_chars=500)
            bounty = f"${int(rep['bounty_usd']):,}" if rep.get("bounty_usd") else "n/a"
            print(f"  Report #{rep['id']} [{rep['program']} | {rep['severity'] or 'n/a'} | {bounty}] — {rep['title']}")
            if rep["bypasses_earlier"]:
                for e in rep["bypasses_earlier"]:
                    print(f"    └── bypasses earlier fix -> #{e['id']} ({e['title']})")
            if rep["later_bypassed_by"]:
                for l in rep["later_bypassed_by"]:
                    print(f"    └── later bypassed by    -> #{l['id']} ({l['title']})")
            if not rep["bypasses_earlier"] and not rep["later_bypassed_by"]:
                print("    (No direct report_refs edges)")

        # 4. Corpus-wide vulnerability class co-occurrence chains
        section("4. Top Cross-Class Attack Chains (`kb.attack_chains()`)")
        chains = kb.attack_chains(limit=10)
        summary = chains["summary"]
        print(
            f"  Graph summary: {summary['class_link_count']} class links | "
            f"{summary['bypass_ref_edges']} bypass-ref edges | "
            f"{summary['duplicate_edges']} duplicate edges\n"
        )
        for idx, edge in enumerate(chains["class_links"][:10], 1):
            print(
                f"  {idx:>2}. {edge['source_name']:<26} <--> {edge['target_name']:<26} "
                f"| {edge['count']:>4} linked reports"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
