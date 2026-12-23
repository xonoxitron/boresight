#!/usr/bin/env python3
"""07 / Offline Corpus Analytics over `data/portable/latest/`.

Pure Python 3.12 standard library (zero external dependencies) — runs directly
over `data/portable/latest/jsonl/*.jsonl.gz` and standalone `boresight.db`
(read-only) to compute:
  1. Summary-only disclosure recoveries (body vs summary, sections origin)
  2. Top programs by disclosed USD bounty
  3. Vulnerability class & top MITRE CWE distribution
  4. CVE coverage: CISA KEV vs Nuclei YAML checks vs FIRST EPSS + cve_map bands
  5. 11 lateral infosec source breakdown (`techniques.jsonl.gz`)
  6. Defense bypass tags & earlier-fix regression chains (`bypasses.jsonl.gz`)
  7. Parity cross-check across `manifest.json`, `jsonl/*.jsonl.gz`, and `boresight.db`

Usage:
  .venv/bin/python examples/07_portable_360_embed/corpus_analytics.py
  .venv/bin/python examples/07_portable_360_embed/corpus_analytics.py --out-json /tmp/boresight-example-analytics.json
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PACK = REPO_ROOT / "data" / "portable" / "latest"

# Canonical 18-class taxonomy matching backend/boresight/core/taxonomy.py (SQLI/RCE before INJ)
CLASS_RULES: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("XSS", "Cross-site Scripting", re.compile(r"cross-site scripting|\bxss\b", re.I)),
    ("CSRF", "Cross-Site Request Forgery", re.compile(r"cross-site request forgery|\bcsrf\b", re.I)),
    ("SSRF", "Server-Side Request Forgery", re.compile(r"server-side request forgery|\bssrf\b", re.I)),
    ("SQLI", "SQL Injection", re.compile(r"sql injection", re.I)),
    ("IDOR", "Insecure Direct Object Reference", re.compile(r"insecure direct object|\bidor\b", re.I)),
    (
        "RCE",
        "Code Execution",
        re.compile(
            r"code injection|command injection|os command|remote code|deserialization|template injection|"
            r"remote file inclusion|unrestricted upload|without integrity check|untrusted control sphere|"
            r"malware|dangerous (method|function)",
            re.I,
        ),
    ),
    (
        "TRAV",
        "Path Traversal",
        re.compile(
            r"path traversal|file inclusion|directory traversal|link following|file name or path|"
            r"search path|resource in another sphere",
            re.I,
        ),
    ),
    (
        "AUTH",
        "Authentication",
        re.compile(
            r"authentication|brute force|session fixation|password|credential|session expiration|"
            r"2fa|reliance on cookies",
            re.I,
        ),
    ),
    (
        "ACL",
        "Access Control",
        re.compile(
            r"access control|authorization|privilege|permission|forced browsing|client-side enforcement|"
            r"untrusted inputs in a security decision|export of android",
            re.I,
        ),
    ),
    (
        "INFO",
        "Information Disclosure",
        re.compile(
            r"information disclosure|information exposure|cleartext|sensitive|exposure|privacy|"
            r"plaintext|debug code",
            re.I,
        ),
    ),
    ("REDIR", "Open Redirect", re.compile(r"open redirect|url redirection", re.I)),
    (
        "LOGIC",
        "Business Logic",
        re.compile(
            r"business logic|race condition|time-of-check|toctou|assumed-immutable|expected behavior|"
            r"incorrect comparison|critical state data|partial string comparison",
            re.I,
        ),
    ),
    (
        "MEM",
        "Memory Corruption",
        re.compile(
            r"buffer|overflow|underflow|out-of-bounds|use after free|memory|double free|null pointer|"
            r"null termination|integer|uninitialized|type confusion|off-by-one|format string|write-what-where",
            re.I,
        ),
    ),
    (
        "DOS",
        "Denial of Service",
        re.compile(
            r"denial of service|resource consumption|uncontrolled recursion|resource exhaustion|"
            r"allocation of resources|throttling|entity expansion|unreachable exit",
            re.I,
        ),
    ),
    (
        "INJ",
        "Injection and Smuggling",
        re.compile(
            r"injection|crlf|smuggling|response splitting|xml external|\bxxe\b|input validation|"
            r"neutralization|url encoding|csv file",
            re.I,
        ),
    ),
    (
        "CRYPTO",
        "Cryptography",
        re.compile(
            r"cryptograph|certificate|weak|random|\bssl\b|\btls\b|man-in-the-middle|hash|"
            r"encryption|data authenticity|key past|reverse dns",
            re.I,
        ),
    ),
    (
        "CONF",
        "Misconfiguration",
        re.compile(
            r"misconfiguration|secure design|ui redress|clickjacking|phishing|spoofing|subdomain takeover|"
            r"cors|origin|logging|obscurity|known vulnerabilities|temporary file|cache poisoning|"
            r"misrepresentation|exceptional conditions|extraneous untrusted",
            re.I,
        ),
    ),
)

CLASS_NAMES: Dict[str, str] = {cid: name for cid, name, _ in CLASS_RULES}
CLASS_NAMES["OTHER"] = "Other weaknesses"


def classify_weakness(weakness: Optional[str]) -> str:
    if not weakness:
        return "OTHER"
    for cid, _label, rx in CLASS_RULES:
        if rx.search(weakness):
            return cid
    return "OTHER"


def iter_jsonl_gz(path: Path) -> Iterable[Dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def print_table(headers: List[str], rows: List[List[str]], right_align: set[int]) -> None:
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(vals: List[str]) -> str:
        parts = []
        for i, v in enumerate(vals):
            parts.append(v.rjust(widths[i]) if i in right_align else v.ljust(widths[i]))
        return "  " + " | ".join(parts)

    print(fmt_row(headers))
    print("  " + "-+-".join("-" * w for w in widths))
    for r in rows:
        print(fmt_row(r))


def analyze_pack(pack_dir: Path, top_n: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    manifest = json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8"))
    jsonl_dir = pack_dir / "jsonl"

    # 1. Reports analytics (bounties, classes, CWEs, summary-only recoveries)
    rep_count = 0
    http200 = 0
    terminal_4xx = 0
    has_body = 0
    has_summary = 0
    summary_only = 0
    both_body_and_summary = 0
    total_bounty = 0.0
    dup_links = 0
    cvss_present = 0

    prog_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"reports": 0, "paid": 0, "bounty_usd": 0.0, "max_bounty": 0.0}
    )
    class_counts: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()
    sev_counts: Counter[str] = Counter()

    for r in iter_jsonl_gz(jsonl_dir / "reports.jsonl.gz"):
        rep_count += 1
        st = r.get("detail_status")
        if st == 200:
            http200 += 1
        elif st in (404, 410):
            terminal_4xx += 1

        body = (r.get("body") or "").strip()
        summary = (r.get("summary") or "").strip()
        if body:
            has_body += 1
        if summary:
            has_summary += 1
        if summary and not body:
            summary_only += 1
        if body and summary:
            both_body_and_summary += 1

        if r.get("original_report_id"):
            dup_links += 1
        if r.get("cvss_score") is not None:
            cvss_present += 1

        eff_bounty = max(float(r.get("bounty") or 0.0), float(r.get("bounty_amount") or 0.0))
        total_bounty += eff_bounty
        prog = (r.get("program_name") or r.get("program") or "Unknown").strip()
        ps = prog_stats[prog]
        ps["reports"] += 1
        if eff_bounty > 0:
            ps["paid"] += 1
            ps["bounty_usd"] += eff_bounty
            if eff_bounty > ps["max_bounty"]:
                ps["max_bounty"] = eff_bounty

        eff_weak = r.get("weakness") or (r.get("weakness_guess") or None)
        class_counts[classify_weakness(eff_weak)] += 1
        if r.get("cwe_id"):
            cwe_counts[str(r["cwe_id"])] += 1
        sev_counts[(r.get("severity") or "unknown").lower()] += 1

    # 2. Sections analytics (origin='body' vs origin='summary')
    sec_count = 0
    sec_origins: Counter[str] = Counter()
    sec_reports: set[int] = set()
    for s in iter_jsonl_gz(jsonl_dir / "sections.jsonl.gz"):
        sec_count += 1
        sec_origins[str(s.get("origin") or "body")] += 1
        sec_reports.add(int(s["report_id"]))

    # 3. 11 Lateral infosec sources analytics
    tech_count = 0
    tech_by_source: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"entries": 0, "topics": set(), "classes": set(), "total_chars": 0}
    )
    for t in iter_jsonl_gz(jsonl_dir / "techniques.jsonl.gz"):
        tech_count += 1
        src = str(t.get("source") or "Unknown")
        rec = tech_by_source[src]
        rec["entries"] += 1
        rec["topics"].add(str(t.get("topic") or ""))
        if t.get("class_id"):
            rec["classes"].add(str(t["class_id"]))
        rec["total_chars"] += len(t.get("text") or "")

    # 4. CVE intelligence analytics (KEV vs Nuclei check vs EPSS)
    cve_count = 0
    kev_total = 0
    nuclei_total = 0
    kev_and_nuclei = 0
    kev_only = 0
    nuclei_only = 0
    kev_ransomware = 0
    epss_present = 0
    epss_ge_50 = 0
    cve_sev: Counter[str] = Counter()

    for c in iter_jsonl_gz(jsonl_dir / "cves.jsonl.gz"):
        cve_count += 1
        is_kev = bool(c.get("kev"))
        has_nuclei = bool((c.get("template_path") or "").strip() or (c.get("check_summary") or "").strip())
        if is_kev:
            kev_total += 1
            if c.get("kev_ransomware"):
                kev_ransomware += 1
        if has_nuclei:
            nuclei_total += 1
        if is_kev and has_nuclei:
            kev_and_nuclei += 1
        elif is_kev:
            kev_only += 1
        elif has_nuclei:
            nuclei_only += 1

        epss = c.get("epss")
        if epss is not None:
            epss_present += 1
            if float(epss) >= 0.50:
                epss_ge_50 += 1
        cve_sev[(c.get("severity") or "unknown").lower()] += 1

    # 5. Bypasses & regression refs
    bypass_reports = 0
    tag_counts: Counter[str] = Counter()
    total_refs = 0
    for b in iter_jsonl_gz(jsonl_dir / "bypasses.jsonl.gz"):
        bypass_reports += 1
        for tg in b.get("tags") or []:
            tag_counts[str(tg)] += 1
        total_refs += len(b.get("refs") or [])

    # 6. Cross-check against standalone read-only SQLite boresight.db
    db_path = pack_dir / "boresight.db"
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        db_counts = {
            tbl: int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            for tbl in ("reports", "sections", "techniques", "cves", "cve_map", "report_embeddings")
        }
        band_labels = {
            0: "Band 0: CISA KEV",
            1: "Band 1: Ready Nuclei Check",
            2: "Band 2: EPSS >= 10%",
            3: "Band 3: EPSS 1% - 10%",
            4: "Band 4: EPSS < 1%",
        }
        cve_map_bands = [
            {"band": int(r[0]), "label": band_labels.get(int(r[0]), f"Band {r[0]}"), "count": int(r[1])}
            for r in conn.execute("SELECT band, COUNT(*) FROM cve_map GROUP BY band ORDER BY band")
        ]
    finally:
        conn.close()

    top_programs = sorted(
        (
            {
                "program": p,
                "reports": v["reports"],
                "paid_reports": v["paid"],
                "bounty_usd": round(v["bounty_usd"], 2),
                "max_bounty_usd": round(v["max_bounty"], 2),
            }
            for p, v in prog_stats.items()
        ),
        key=lambda x: (-x["bounty_usd"], -x["reports"], x["program"]),
    )[:top_n]

    lateral_rows = sorted(
        (
            {
                "source": src,
                "entries": d["entries"],
                "topics": len(d["topics"]),
                "classes": len(d["classes"]),
                "avg_chars": round(d["total_chars"] / max(1, d["entries"])),
            }
            for src, d in tech_by_source.items()
        ),
        key=lambda x: (-x["entries"], x["source"]),
    )

    parity_ok = (
        rep_count == db_counts["reports"] == manifest["table_counts"]["reports"]
        and sec_count == db_counts["sections"] == manifest["table_counts"]["sections"]
        and tech_count == db_counts["techniques"] == manifest["table_counts"]["techniques"]
        and cve_count == db_counts["cves"] == manifest["table_counts"]["cves"]
    )

    return {
        "pack_id": manifest.get("pack_id"),
        "pack_dir": str(pack_dir),
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "parity_verified": parity_ok,
        "summary_recovery": {
            "total_reports": rep_count,
            "http_200_disclosures": http200,
            "terminal_404_410": terminal_4xx,
            "reports_with_body": has_body,
            "reports_with_summary": has_summary,
            "summary_only_recovered": summary_only,
            "both_body_and_summary": both_body_and_summary,
            "sections_total": sec_count,
            "sections_origin_body": sec_origins.get("body", 0),
            "sections_origin_summary": sec_origins.get("summary", 0),
            "reports_with_sections": len(sec_reports),
            "total_bounty_usd": round(total_bounty, 2),
            "cvss_present": cvss_present,
            "duplicate_links": dup_links,
        },
        "top_programs_by_bounty": top_programs,
        "class_distribution": [
            {"class_id": cid, "label": CLASS_NAMES.get(cid, cid), "count": cnt}
            for cid, cnt in class_counts.most_common()
        ],
        "top_cwes": [{"cwe_id": k, "count": v} for k, v in cwe_counts.most_common(top_n)],
        "severity_distribution": dict(sev_counts.most_common()),
        "cve_coverage": {
            "total_cves": cve_count,
            "cisa_kev": kev_total,
            "nuclei_checks": nuclei_total,
            "kev_and_nuclei": kev_and_nuclei,
            "kev_only": kev_only,
            "nuclei_only": nuclei_only,
            "kev_ransomware": kev_ransomware,
            "epss_scored": epss_present,
            "epss_ge_50pct": epss_ge_50,
            "severities": dict(cve_sev.most_common()),
            "cve_map_total": db_counts["cve_map"],
            "cve_map_bands": cve_map_bands,
        },
        "lateral_sources": lateral_rows,
        "bypasses": {
            "tagged_reports": bypass_reports,
            "total_tag_edges": sum(tag_counts.values()),
            "fix_regression_refs": total_refs,
            "top_tags": [{"tag": k, "count": v} for k, v in tag_counts.most_common(12)],
        },
        "db_counts": db_counts,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline corpus analytics over Boresight portable pack")
    ap.add_argument("--pack", type=Path, default=DEFAULT_PACK, help="Path to portable pack directory")
    ap.add_argument("--top", type=int, default=12, help="Rows to show in ranked tables")
    ap.add_argument("--out-json", type=Path, default=None, help="Optional path to write full JSON summary")
    args = ap.parse_args()

    pack_dir = args.pack.expanduser().resolve()
    report = analyze_pack(pack_dir, top_n=max(5, args.top))
    sr = report["summary_recovery"]
    cc = report["cve_coverage"]

    print("=== Boresight Portable Pack — Offline Corpus Analytics ===")
    print(f"Pack ID  : {report['pack_id']}")
    print(f"Parity   : {'PASS' if report['parity_verified'] else 'FAIL'} (JSONL.gz == boresight.db == manifest.json)")
    print(f"Runtime  : {report['elapsed_sec']} s\n")

    print("1. HackerOne Disclosures & Summary-Only Recovery")
    print_table(
        ["Metric", "Count"],
        [
            ["Total HackerOne reports", f"{sr['total_reports']:,}"],
            ["Full HTTP 200 disclosures", f"{sr['http_200_disclosures']:,}"],
            ["Terminal 404/410 unavailable", f"{sr['terminal_404_410']:,}"],
            ["Reports with non-empty body", f"{sr['reports_with_body']:,}"],
            ["Reports with non-empty summary", f"{sr['reports_with_summary']:,}"],
            ["Summary-only disclosures RECOVERED", f"{sr['summary_only_recovered']:,}"],
            ["Chunked write-up sections (total)", f"{sr['sections_total']:,}"],
            ["  sections origin='body'", f"{sr['sections_origin_body']:,}"],
            ["  sections origin='summary'", f"{sr['sections_origin_summary']:,}"],
            ["Recorded total bounty (USD)", f"${sr['total_bounty_usd']:,.2f}"],
            ["CVSS scores / Duplicate graph edges", f"{sr['cvss_present']:,} / {sr['duplicate_links']:,}"],
        ],
        right_align={1},
    )

    print(f"\n2. Top {len(report['top_programs_by_bounty'])} Programs by Disclosed Bounty")
    print_table(
        ["Program", "Reports", "Paid", "Total Bounty", "Max Single"],
        [
            [
                p["program"],
                f"{p['reports']:,}",
                f"{p['paid_reports']:,}",
                f"${p['bounty_usd']:,.2f}",
                f"${p['max_bounty_usd']:,.2f}",
            ]
            for p in report["top_programs_by_bounty"]
        ],
        right_align={1, 2, 3, 4},
    )

    print("\n3. Vulnerability Class Distribution (Top 10) & Top 10 MITRE CWEs")
    top_cls = report["class_distribution"][:10]
    top_cwe = report["top_cwes"][:10]
    rows_combined = []
    for i in range(max(len(top_cls), len(top_cwe))):
        c = top_cls[i] if i < len(top_cls) else {"class_id": "", "label": "", "count": 0}
        w = top_cwe[i] if i < len(top_cwe) else {"cwe_id": "", "count": 0}
        rows_combined.append([
            c["class_id"],
            c["label"][:28],
            f"{c['count']:,}" if c["class_id"] else "",
            w["cwe_id"],
            f"{w['count']:,}" if w["cwe_id"] else "",
        ])
    print_table(["Class", "Label", "Reports", "CWE", "Reports"], rows_combined, right_align={2, 4})

    print("\n4. CVE Intelligence: CISA KEV vs Nuclei YAML Checks & Radial Map")
    cve_rows = [
        ["Indexed CVEs (cves.jsonl.gz)", f"{cc['total_cves']:,}"],
        ["Nuclei YAML checks", f"{cc['nuclei_checks']:,}"],
        ["CISA KEV total (ransomware-linked)", f"{cc['cisa_kev']:,} ({cc['kev_ransomware']:,})"],
        ["KEV + Nuclei check overlap", f"{cc['kev_and_nuclei']:,}"],
        ["KEV without Nuclei check", f"{cc['kev_only']:,}"],
        ["FIRST EPSS scored (EPSS >= 50%)", f"{cc['epss_scored']:,} ({cc['epss_ge_50pct']:,})"],
        ["Radial cve_map total (boresight.db)", f"{cc['cve_map_total']:,}"],
    ]
    for b in cc["cve_map_bands"]:
        cve_rows.append([f"  {b['label']}", f"{b['count']:,}"])
    print_table(["CVE Coverage Metric", "Count"], cve_rows, right_align={1})

    print(f"\n5. {len(report['lateral_sources'])} Complementary Lateral Infosec Sources (techniques.jsonl.gz)")
    print_table(
        ["Source", "Entries", "Topics", "Classes", "Avg Chars"],
        [
            [s["source"], f"{s['entries']:,}", f"{s['topics']:,}", f"{s['classes']:,}", f"{s['avg_chars']:,}"]
            for s in report["lateral_sources"]
        ],
        right_align={1, 2, 3, 4},
    )

    bp = report["bypasses"]
    print(
        f"\n6. Defense Bypasses: {bp['tagged_reports']:,} reports | {bp['total_tag_edges']:,} tag edges | "
        f"{bp['fix_regression_refs']:,} earlier-fix regression refs"
    )
    print("   Top bypass tags: " + ", ".join(f"{t['tag']}={t['count']}" for t in bp["top_tags"]))

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"\n[OK] Wrote structured analytics JSON -> {args.out_json}")

    return 0 if report["parity_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
