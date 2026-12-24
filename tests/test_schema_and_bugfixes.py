"""Schema integrity, FTS5 verification, HexBrainAI bugfixes, and ingest/core parity tests."""

from __future__ import annotations

import gzip
import json
import socket
import sqlite3
import time
from pathlib import Path

import pytest

from boresight.core import cves as core_cves
from boresight.core import defences as core_defences
from boresight.core import taxonomy as core_taxonomy
from boresight.core.db import Database, escape_like
from boresight.ingest import h1_details, indexer


FTS_TABLES = (
    "reports_fts",
    "sections_fts",
    "techniques_fts",
    "cves_fts",
    "cve_info_fts",
    "custom_docs_fts",
)


def test_live_db_readonly_health_and_wal(live_db_path: Path) -> None:
    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True, timeout=15.0)
    try:
        jm = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(jm).lower() == "wal"
        qc = conn.execute("PRAGMA quick_check").fetchone()[0]
        assert qc == "ok"
        fks = conn.execute("PRAGMA foreign_key_check").fetchall()
        assert fks == [], f"Foreign key violations in live DB: {fks[:5]}"

        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        assert total == 15316, f"Expected 15,316 H1 reports, got {total}"
        bounty_sum = conn.execute("SELECT SUM(COALESCE(bounty, 0)) FROM reports").fetchone()[0]
        assert bounty_sum >= 4_948_000.0, f"CSV bounties clobbered: sum={bounty_sum}"
    finally:
        conn.close()


def test_snapshot_full_integrity_and_all_six_fts5_tables(snapshot_db_path: Path) -> None:
    conn = sqlite3.connect(str(snapshot_db_path), timeout=30.0)
    try:
        ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert ic == "ok"
        fks = conn.execute("PRAGMA foreign_key_check").fetchall()
        assert fks == []
        for tbl in FTS_TABLES:
            conn.execute(f"INSERT INTO {tbl}({tbl}) VALUES('integrity-check')")
    finally:
        conn.close()


def test_sections_contain_both_body_and_summary_origins(live_db_path: Path) -> None:
    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True, timeout=15.0)
    try:
        body_n = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'body'").fetchone()[0]
        sum_n = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'summary'").fetchone()[0]
        assert body_n > 0, "Expected sections with origin='body'"
        assert sum_n > 0, "Expected sections with origin='summary' (HexBrainAI summary-only fix)"
        # Ensure no H1 numeric weakness ID leaked into cwe_id
        bad_cwe = conn.execute(
            "SELECT COUNT(*) FROM reports WHERE cwe_id IS NOT NULL AND cwe_id NOT LIKE 'CWE-%'"
        ).fetchone()[0]
        assert bad_cwe == 0, f"Found {bad_cwe} malformed non-'CWE-*' cwe_id rows"
    finally:
        conn.close()


@pytest.mark.synthetic
def test_h1_details_commit_batch_preserves_bounty_h1_wid_cwe_cvss_and_summary(
    tmp_path: Path, repo_root: Path
) -> None:
    """Verify all empirical #12 H1 JSON ingestion bugfixes on an isolated DB."""
    db_file = tmp_path / "h1_fix_test.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    conn.executescript((repo_root / "db" / "schema.sql").read_text(encoding="utf-8"))

    # Seed report #341876 with nonzero CSV bounty ($5000) and report #502758 (summary-only)
    conn.execute(
        "INSERT INTO reports(id, title, program_name, bounty, votes, weakness) VALUES (?, ?, ?, ?, ?, ?)",
        (341876, "SSRF bypass via redirect", "Shopify", 5000.0, 200, None),
    )
    conn.execute(
        "INSERT INTO reports(id, title, program_name, bounty, votes, weakness) VALUES (?, ?, ?, ?, ?, ?)",
        (502758, "Summary only disclosure", "Acme", 1000.0, 50, "Information Disclosure"),
    )
    conn.commit()

    payload_341876 = {
        "id": 341876,
        "title": "SSRF bypass via redirect",
        "team": {"handle": "shopify", "profile": {"name": "Shopify"}},
        "severity_rating": "high",
        "severity": {
            "rating": "high",
            "score": 8.6,
            "metrics": {
                "attack_vector": "network",
                "attack_complexity": "low",
                "privileges_required": "none",
                "user_interaction": "none",
                "scope": "changed",
                "confidentiality": "high",
                "integrity": "none",
                "availability": "none",
            },
        },
        "weakness": {"id": 68, "name": "Server-Side Request Forgery (SSRF)"},
        "bounty_amount": None,  # omitted in public .json -> must NOT clobber CSV $5000!
        "has_bounty?": True,
        "vote_count": 215,
        "substate": "resolved",
        "cve_ids": [],
        "summaries": [
            {"category": "researcher", "can_view?": True},  # empty stub -> must be ignored!
            {"category": "team", "content": "Team summary explaining the SSRF webhook allowlist bypass in detail for reproduction."},
        ],
        "vulnerability_information": (
            "## Steps to Reproduce\n\n"
            "Bypassed the SSRF allowlist using a 302 redirect.\n\n"
            "```bash\n"
            "# This comment inside a code fence MUST NOT split a heading!\n"
            "curl -i https://target.example/webhook?url=http://attacker/redir\n"
            "```\n"
        ),
        "original_report_id": None,
        "attachments": [{"id": 1}],
    }
    payload_502758 = {
        "id": 502758,
        "title": "Summary only disclosure",
        "team": {"handle": "acme", "profile": {"name": "Acme"}},
        "severity_rating": "medium",
        "weakness": {"id": 18, "name": "Information Disclosure"},
        "vulnerability_information": "",  # 0-char body!
        "summaries": [
            {"category": "team", "content": "Full reproduction steps live solely inside summaries[]. Send GET /internal/debug to leak secrets and bypass access controls."}
        ],
        "substate": "resolved",
        "vote_count": 55,
    }

    batch = [
        h1_details.FetchResult(
            341876, "Shopify", "ok", 200, json.dumps(payload_341876).encode("utf-8"), payload_341876
        ),
        h1_details.FetchResult(
            502758, "Acme", "ok", 200, json.dumps(payload_502758).encode("utf-8"), payload_502758
        ),
    ]
    n_ok, n_nf, n_err = h1_details._commit_batch(conn, batch, {341876, 502758}, inline_index=True)
    assert (n_ok, n_nf, n_err) == (2, 0, 0)

    r1 = dict(conn.execute("SELECT * FROM reports WHERE id = 341876").fetchone())
    assert r1["h1_weakness_id"] == 68
    assert r1["cwe_id"] == "CWE-918", f"Expected CWE-918 (not 68), got {r1['cwe_id']}"
    assert r1["bounty"] == 5000.0, "Nonzero CSV bounty was clobbered!"
    assert r1["cvss_score"] == 8.6
    assert r1["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
    assert r1["raw_json_gz"] is not None and json.loads(gzip.decompress(r1["raw_json_gz"]))["id"] == 341876

    secs1 = [dict(x) for x in conn.execute("SELECT origin, heading, text FROM sections WHERE report_id = 341876 ORDER BY seq").fetchall()]
    assert any(s["origin"] == "body" for s in secs1)
    assert any(s["origin"] == "summary" for s in secs1)
    assert not any(
        (s["heading"] or "").startswith("This comment inside") for s in secs1
    ), f"Fence comment falsely parsed as heading: {secs1}"

    secs2 = [dict(x) for x in conn.execute("SELECT origin, heading, text FROM sections WHERE report_id = 502758").fetchall()]
    assert len(secs2) == 1 and secs2[0]["origin"] == "summary"
    conn.close()


@pytest.mark.synthetic
def test_fence_aware_chunking_in_both_ingest_and_core() -> None:
    md = (
        "## Reproduction\n\n"
        "First send a crafted request to trigger the flaw and verify the response header.\n\n"
        "```python\n"
        "# Fake Heading Inside Backtick Fence\n"
        "import requests\n"
        "requests.get('http://127.0.0.1/')\n"
        "```\n\n"
        "~~~bash\n"
        "## Fake Heading Inside Tilde Fence\n"
        "curl -v https://example.com\n"
        "~~~\n\n"
        "## Impact\n\n"
        "Allows reading internal cloud metadata endpoints and pivoting into VPC services."
    )
    ing_parts = indexer.split_passages(md)
    core_parts = core_defences.passages(md)

    ing_headings = [h for h, _ in ing_parts]
    core_headings = [p["heading"] for p in core_parts]

    for headings in (ing_headings, core_headings):
        assert not any(h and "Fake Heading" in h for h in headings), f"Code fence split leaked heading: {headings}"
        assert any(h == "Reproduction" for h in headings)
        assert any(h == "Impact" for h in headings)


@pytest.mark.synthetic
def test_taxonomy_and_defences_parity_between_ingest_and_core() -> None:
    # Exact CLASSES order parity (SQLI and RCE MUST precede INJ)
    ing_cls_ids = [cid for cid, _name, _rx in indexer.CLASSES]
    core_cls_ids = [c.id for c in core_taxonomy.CLASSES]
    assert ing_cls_ids == core_cls_ids
    assert ing_cls_ids.index("SQLI") < ing_cls_ids.index("INJ")
    assert ing_cls_ids.index("RCE") < ing_cls_ids.index("INJ")
    assert core_taxonomy.class_of("SQL Injection").id == "SQLI"
    assert core_taxonomy.class_of("OS Command Injection").id == "RCE"
    assert core_taxonomy.class_of("CRLF Injection").id == "INJ"

    # Exact TITLE_RULES order & parity across tricky titles + "" sentinel
    assert len(indexer.TITLE_RULES) == len(core_taxonomy.TITLE_RULES) == 27
    samples = [
        ("Stored XSS in profile bio", "Cross-site Scripting (XSS) - Stored"),
        ("Reflected XSS in search parameter", "Cross-site Scripting (XSS) - Reflected"),
        ("DOM XSS via location.hash", "Cross-site Scripting (XSS) - DOM"),
        ("HTML injection in comments", "Cross-site Scripting (XSS) - Generic"),
        ("Privilege escalation from member to admin via password reset", "Privilege Escalation"),
        ("OAuth token theft allows account takeover", "Improper Authentication - Generic"),
        ("User can view private billing invoices without permission", "Improper Access Control - Generic"),
        ("SQL injection in login form", "SQL Injection"),
        ("Totally unrelated generic bug title xyz123", ""),
    ]
    for title, expected in samples:
        assert indexer.guess_weakness(title) == expected, f"ingest guess_weakness mismatch for {title!r}"
        assert core_taxonomy.guess_weakness(title) == expected, f"core guess_weakness mismatch for {title!r}"

    # Exact 18 DEFENCES IDs parity
    ing_def_ids = [did for did, _name, _rx in indexer.DEFENCES]
    core_def_ids = [d.id for d in core_defences.DEFENCES]
    assert ing_def_ids == core_def_ids
    assert len(ing_def_ids) == 18

    # tag_report & referenced_reports parity
    sample_title = "Bypass of Cloudflare WAF and SSRF fix from #341876"
    sample_body = "We circumvented the 127.0.0.1 allowlist and incomplete fix for reports/123456 using 302 redirect."
    assert set(indexer.tag_report(sample_title, sample_body)) == set(core_defences.tag_report(sample_title, sample_body))
    assert set(indexer.referenced_reports(sample_title, sample_body)) == set(
        core_defences.referenced_reports(sample_title, sample_body)
    )
    assert {341876, 123456} <= set(core_defences.referenced_reports(sample_title, sample_body))


@pytest.mark.synthetic
def test_cves_redos_guard_aliases_and_semver() -> None:
    # 100-char ReDoS guard: 50,000-char pathological string must parse in < 20ms
    evil = "apache " + ("1." * 25_000) + "a"
    t0 = time.perf_counter()
    name, ver = core_cves.parse_tech(evil)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert elapsed_ms < 25.0, f"parse_tech ReDoS slow: {elapsed_ms:.1f}ms"
    assert len(name) <= 100

    assert core_cves.parse_tech("apache http server 2.4.49") == ("apache http server", "2.4.49")
    assert core_cves.same_product("apache", {"product": "http_server", "vendor": "apache"}) is True
    assert core_cves.same_product("iis", {"product": "internet_information_services", "vendor": "microsoft"}) is True
    assert core_cves.same_product("apache", {"product": "wordpress_plugin", "vendor": "other"}) is False
    assert (
        core_cves.looks_affected(
            "2.4.49", {"name": "Apache 2.4.49 Path Traversal", "description": "Affects Apache before 2.4.50", "cpe": ""}
        )
        == "likely"
    )
    assert (
        core_cves.looks_affected(
            "2.4.55", {"name": "Apache 2.4.49 Path Traversal", "description": "Affects Apache before 2.4.50", "cpe": ""}
        )
        == "unlikely"
    )


def test_sql_like_escaping_handles_wildcards(live_db_path: Path) -> None:
    assert escape_like("100%_test\\x") == "%100\\%\\_test\\\\x%"
    db = Database(live_db_path, readonly=True)
    try:
        # '%' should NOT act as a match-all wildcard when searching program names!
        res = db.list_reports(program="%", limit=10)
        assert res["total"] == 0, f"Unescaped LIKE wildcard matched {res['total']} reports!"
        res_under = db.list_reports(program="______", limit=10)
        assert res_under["total"] == 0, f"Unescaped LIKE '_' matched {res_under['total']} reports!"
    finally:
        db.close()


def test_phase_b_100pct_h1_completion_11_lateral_sources_and_100pct_vectors(live_db_path: Path) -> None:
    """Assert Phase B 100.0% H1 completion, all 11 lateral infosec sources, and 100% Int8 vector coverage (0 orphans)."""
    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True, timeout=15.0)
    try:
        r = conn.execute(
            """
            SELECT COUNT(*) total,
                   SUM(detail_at IS NULL) pending,
                   SUM(detail_status = 200) ok200,
                   SUM(detail_status IN (404, 410)) nf404,
                   SUM(body IS NOT NULL AND length(body) > 0) with_body,
                   SUM(summary IS NOT NULL AND length(summary) > 0) with_summary,
                   SUM(raw_json_gz IS NOT NULL) with_raw_gz,
                   SUM(h1_weakness_id IS NOT NULL) with_h1_wid,
                   SUM(cwe_id IS NOT NULL) with_cwe
            FROM reports
            """
        ).fetchone()
        assert r[0] == 15316
        assert r[1] == 0, f"Expected 100% H1 completion (pending_detail==0), got {r[1]}"
        assert r[2] == 12589, f"Expected 12,589 HTTP 200 reports, got {r[2]}"
        assert r[3] == 2727, f"Expected 2,727 terminal 404/410 reports, got {r[3]}"
        assert r[4] >= 9900 and r[5] >= 3800
        assert r[6] == 12589
        assert r[7] >= 11000 and r[8] >= 13400

        sec_tot, sec_body, sec_sum = conn.execute(
            "SELECT COUNT(*), SUM(origin='body'), SUM(origin='summary') FROM sections"
        ).fetchone()
        assert sec_tot == 43082
        assert sec_body > 38000 and sec_sum > 4500

        # All 11 lateral infosec knowledge sources
        expected_sources = {
            "Exploit-DB",
            "HackTricks",
            "PayloadsAllTheThings",
            "OWASP-CheatSheets",
            "MITRE-CWE",
            "MITRE-ATTACK",
            "OWASP-WSTG",
            "MITRE-CAPEC",
            "GTFOBins",
            "SigmaHQ",
            "LOLBAS",
        }
        src_counts = dict(
            conn.execute("SELECT source, COUNT(*) FROM techniques GROUP BY source").fetchall()
        )
        assert set(src_counts.keys()) == expected_sources, f"Lateral source mismatch: {src_counts}"
        assert sum(src_counts.values()) == 10088

        # 100% Int8 vector coverage across all 4 populated scopes with ZERO orphans
        checks = [
            ("reports", "report_embeddings", "id", "report_id", 15316),
            ("sections", "section_embeddings", "id", "section_id", 43082),
            ("techniques", "technique_embeddings", "id", "technique_id", 10088),
            ("cves", "cve_embeddings", "id", "cve_id", 6354),
        ]
        total_vecs = 0
        for base_tbl, emb_tbl, pk_col, fk_col, expected_n in checks:
            base_n = conn.execute(f"SELECT COUNT(*) FROM {base_tbl}").fetchone()[0]
            emb_n = conn.execute(f"SELECT COUNT(*) FROM {emb_tbl}").fetchone()[0]
            orphans = conn.execute(
                f"SELECT COUNT(*) FROM {emb_tbl} e LEFT JOIN {base_tbl} b ON b.{pk_col} = e.{fk_col} "
                f"WHERE b.{pk_col} IS NULL"
            ).fetchone()[0]
            assert base_n == expected_n, f"{base_tbl} count {base_n} != {expected_n}"
            assert emb_n == base_n, f"{emb_tbl} count {emb_n} != {base_tbl} count {base_n}"
            assert orphans == 0, f"{emb_tbl} has {orphans} orphan vectors!"
            total_vecs += emb_n
        assert total_vecs == 74840
    finally:
        conn.close()


def test_offline_runtime_never_opens_network_on_unfetched_report(
    live_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_network(*args, **kwargs):
        raise AssertionError(f"Outbound network attempted at runtime: {args} {kwargs}")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    db = Database(live_db_path, readonly=True)
    try:
        # Exercise a 404/withdrawn report (no body) AND a nonexistent ID under forbidden sockets
        row = db.fetchone("SELECT id FROM reports WHERE detail_at IS NULL OR body IS NULL LIMIT 1")
        assert row is not None
        rep = db.get_report(int(row["id"]))
        assert rep is not None and rep["id"] == int(row["id"])
        assert db.get_report(999999999) is None
    finally:
        db.close()
