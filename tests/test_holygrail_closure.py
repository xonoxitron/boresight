"""Holy-Grail QC closure tests for Boresight v0.7.0.

Verifies:
  1. [HIGH] MCP NUL-byte fail-closed rejection (never silently strips `\\x00`):
     - `boresight_get_cve("CVE-2024-0001\\x00")` -> `isError: true`
     - `boresight_search_reports("ssrf\\x00' OR 1=1--")` -> `isError: true`
     - Unknown/nested NUL arguments -> `isError: true`
     - Non-tool MCP params (`name`, `resources/read`, `prompts/get`, `completion/complete`) -> JSON-RPC `-32602`
     - Live `boresight mcp-stdio` subprocess rejects NUL inputs and stays alive for subsequent benign calls
  2. [MEDIUM] `export --target bounty-report-studio`:
     - Payout quantiles are computed from a single coherent distribution with `p25 <= median <= p75 <= max`
     - `--vuln-class SSRF` maps cleanly to `CWE-918` (never hijacked by unrelated `CWE-297` text hits)
  3. [LOW] Clean missing-DB CLI error:
     - When `BORESIGHT_DB` does not exist, CLI prints a single-line actionable error and exits non-zero
       with zero raw Python traceback.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from pathlib import Path

import pytest

from conftest import REPO_ROOT, VENV_CLI


def _seed_closure_db(db_path: Path) -> Path:
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)
        # Program "HackerOne" with a realistic payout distribution (p25=500, median=1250, p75=2500, max=5000)
        # plus one high-bounty report ($4000) matching our SSRF scenario query, recreating the exact
        # mixed-distribution inversion scenario (`median 4000 > p75 2500`) from the E2E QC audit.
        rows = [
            (
                801001,
                "Unauthenticated MCP server RCE and SSRF to IMDS on T4 AI host",
                "hackerone",
                "HackerOne",
                "critical",
                "resolved",
                4000.0,
                190,
                "Server-Side Request Forgery (SSRF)",
                "CWE-918",
                '["CVE-2024-0001"]',
                9.8,
                "2026-02-01T00:00:00Z",
                "SSRF to cloud IMDS on AI host yields temporary credentials.",
                "Send crafted URL to webhook renderer to reach 169.254.169.254.",
            ),
            (
                801002,
                "Stored XSS in Markdown preview widget",
                "hackerone",
                "HackerOne",
                "medium",
                "resolved",
                500.0,
                25,
                "Cross-site Scripting (XSS)",
                "CWE-79",
                "[]",
                5.4,
                "2026-01-10T00:00:00Z",
                "Markdown link sanitizer bypass.",
                "Inject javascript payload.",
            ),
            (
                801003,
                "CSRF on notification preferences endpoint",
                "hackerone",
                "HackerOne",
                "low",
                "resolved",
                500.0,
                12,
                "Cross-Site Request Forgery (CSRF)",
                "CWE-352",
                "[]",
                4.3,
                "2026-01-12T00:00:00Z",
                "Missing anti-CSRF token check.",
                "Submit cross-origin form.",
            ),
            (
                801004,
                "Information disclosure in audit export CSV",
                "hackerone",
                "HackerOne",
                "medium",
                "resolved",
                1250.0,
                40,
                "Information Disclosure",
                "CWE-200",
                "[]",
                5.3,
                "2026-01-15T00:00:00Z",
                "Internal team email exposed in CSV.",
                "Download CSV export.",
            ),
            (
                801005,
                "IDOR on draft report attachment download",
                "hackerone",
                "HackerOne",
                "high",
                "resolved",
                2500.0,
                75,
                "Insecure Direct Object Reference (IDOR)",
                "CWE-639",
                "[]",
                7.5,
                "2026-01-18T00:00:00Z",
                "Predictable attachment ID exposes other report files.",
                "Change attachment_id parameter.",
            ),
            (
                801006,
                "Access control bypass in enterprise SAML group sync",
                "hackerone",
                "HackerOne",
                "high",
                "resolved",
                2500.0,
                95,
                "Improper Access Control - Generic",
                "CWE-284",
                "[]",
                8.1,
                "2026-01-20T00:00:00Z",
                "Revoked SAML user retains admin group membership.",
                "Replay SAML assertion.",
            ),
            (
                801007,
                "Subdomain takeover on stale marketing CNAME",
                "hackerone",
                "HackerOne",
                "low",
                "resolved",
                500.0,
                18,
                "Improper Access Control - Generic",
                "CWE-284",
                "[]",
                3.7,
                "2026-01-22T00:00:00Z",
                "Dangling CNAME record.",
                "Claim unclaimed bucket.",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, substate, bounty, votes,
                weakness, cwe_id, cve_ids, cvss_score, disclosed_at, summary, body
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.execute(
            """
            INSERT INTO cves(
                id, name, severity, description, vendor, product, cvss, cwe, kev, epss, template_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2024-0001",
                "Synthetic SSRF Test CVE",
                "critical",
                "Synthetic SSRF vulnerability in demo gateway.",
                "acme",
                "gateway",
                9.8,
                "CWE-918",
                1,
                0.95,
                "cves/2024/CVE-2024-0001.yaml",
            ),
        )
        # Deliberately seed a noisy MITRE-CWE row (CWE-297) matching "host" in the scenario
        # WITHOUT seeding CWE-918 in techniques, proving explicit `--vuln-class SSRF` still resolves to CWE-918!
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "MITRE-CWE",
                "CWE-297: Improper Validation of Certificate with Host Mismatch",
                "CRYPTO",
                "CWE-297: Improper Validation of Certificate with Host Mismatch",
                "Unauthenticated MCP server host certificate mismatch on T4 AI host.",
                "https://cwe.mitre.org/data/definitions/297.html",
                "MITRE-CWE:CWE-297",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "OWASP-CheatSheets",
                "Server Side Request Forgery Prevention",
                "SSRF",
                "SSRF_Prevention.md",
                "Validate scheme and host allowlist; block 169.254.169.254 IMDS endpoints.",
                "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                "OWASP-CheatSheets:SSRF",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


@pytest.mark.synthetic
def test_mcp_nul_byte_arguments_fail_closed(tmp_path: Path) -> None:
    """Prove NUL bytes in tool arguments are NEVER silently stripped and fail closed with isError=True."""
    from boresight.api.mcp import handle_rpc_message
    from boresight.core.tools import ToolError, _str
    from boresight.sdk import BoresightKB

    # Direct sanitizer fails closed with ToolError (subclass of ValueError)
    with pytest.raises((ToolError, ValueError), match="NUL"):
        _str("CVE-2024-0001\x00")

    db_path = _seed_closure_db(tmp_path / "boresight.db")
    with BoresightKB(db_path, readonly=True) as kb:
        # 1) boresight_get_cve("CVE-2024-0001\x00") -> isError: true
        res_cve = handle_rpc_message(
            kb.tools,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "boresight_get_cve", "arguments": {"id": "CVE-2024-0001\x00"}},
            },
            caller="mcp_stdio",
        )
        assert res_cve is not None and "result" in res_cve
        assert res_cve["result"]["isError"] is True
        assert "NUL" in res_cve["result"]["content"][0]["text"]

        # 2) boresight_search_reports("ssrf\x00' OR 1=1--") -> isError: true
        res_search = handle_rpc_message(
            kb.tools,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "boresight_search_reports",
                    "arguments": {"query": "ssrf\x00' OR 1=1--", "limit": 2},
                },
            },
            caller="mcp_stdio",
        )
        assert res_search is not None and "result" in res_search
        assert res_search["result"]["isError"] is True
        assert "NUL" in res_search["result"]["content"][0]["text"]

        # 3) Unexpected key or nested list element containing NUL -> isError: true
        res_bypass = handle_rpc_message(
            kb.tools,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "boresight_find_bypasses",
                    "arguments": {"protection": "ssrf\x00../../../etc/passwd"},
                },
            },
            caller="mcp_stdio",
        )
        assert res_bypass is not None and res_bypass["result"]["isError"] is True

        res_nested = handle_rpc_message(
            kb.tools,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "boresight_find_cves",
                    "arguments": {"technologies": ["gateway\x001.0"]},
                },
            },
            caller="mcp_stdio",
        )
        assert res_nested is not None and res_nested["result"]["isError"] is True

        # 4) Non-tool MCP params containing NUL -> JSON-RPC -32602
        for rid, req in enumerate(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": "boresight_get_cve\x00", "arguments": {"id": "CVE-2024-0001"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "prompts/get",
                    "params": {"name": "hunt_program", "arguments": {"program": "HackerOne\x00"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "completion/complete",
                    "params": {"ref": {"type": "ref/prompt", "name": "hunt_program"}, "argument": {"name": "program", "value": "Hack\x00"}},
                },
            ],
            start=10,
        ):
            out = handle_rpc_message(kb.tools, req, caller="mcp_stdio")
            assert out is not None and "error" in out, f"Expected JSON-RPC error for req {rid}: {out}"
            assert out["error"]["code"] == -32602

        # 5) Benign call still succeeds immediately afterwards
        res_ok = handle_rpc_message(
            kb.tools,
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {"name": "boresight_get_cve", "arguments": {"id": "CVE-2024-0001"}},
            },
            caller="mcp_stdio",
        )
        assert res_ok is not None and res_ok["result"]["isError"] is False
        assert res_ok["result"]["structuredContent"]["id"] == "CVE-2024-0001"


@pytest.mark.synthetic
def test_mcp_stdio_subprocess_nul_byte_fail_closed(tmp_path: Path) -> None:
    """Verify live `boresight mcp-stdio` rejects NUL payloads cleanly and stays alive."""
    db_path = _seed_closure_db(tmp_path / "boresight.db")
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "boresight_get_cve", "arguments": {"id": "CVE-2024-0001\x00"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "boresight_search_reports", "arguments": {"query": "ssrf\x00' OR 1=1--", "limit": 2}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "boresight_get_cve", "arguments": {"id": "CVE-2024-0001"}},
        },
    ]
    stdin_payload = "\n".join(json.dumps(f) for f in frames) + "\n"
    proc = subprocess.run(
        [str(VENV_CLI), "mcp-stdio", "--readonly", "--profile", "core", "--db", str(db_path)],
        input=stdin_payload,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_id = {r["id"]: r for r in responses}
    assert by_id[2]["result"]["isError"] is True
    assert by_id[3]["result"]["isError"] is True
    assert by_id[4]["result"]["isError"] is False
    assert by_id[4]["result"]["structuredContent"]["id"] == "CVE-2024-0001"


@pytest.mark.synthetic
def test_bounty_report_studio_export_monotonic_quantiles_and_ssrf_cwe918(tmp_path: Path) -> None:
    """Verify `export --target bounty-report-studio` never inverts payout quantiles
    (`p25 <= median <= p75 <= max`) and maps `--vuln-class SSRF` cleanly to `CWE-918`."""
    from boresight.core.ecosystem import build_bounty_report_studio_draft
    from boresight.sdk import BoresightKB

    db_path = _seed_closure_db(tmp_path / "boresight.db")
    with BoresightKB(db_path, readonly=True) as kb:
        bundle = kb.export_ecosystem(
            "bounty-report-studio",
            program="HackerOne",
            scenario="Unauthenticated MCP server RCE and SSRF to IMDS on T4 AI host",
            vuln_class="SSRF",
            limit=3,
            validate_schema=True,
        )
        assert bundle["validated"] is True
        payload = bundle["payload"]

        # 1) CWE-918 mapped cleanly (NEVER hijacked by noisy CWE-297 host-mismatch hit)
        assert payload["cwe_id"] == "CWE-918"
        assert "CWE-297" not in payload.get("cwe_label", "")
        assert payload["bounty_report_studio_report"]["cwe"].startswith("CWE-918")

        # 2) Payout quantiles strictly monotonic from a single distribution
        payout = payload["empirical_payout_usd"]
        assert payout["p25"] is not None
        assert payout["median"] is not None
        assert payout["p75"] is not None
        assert payout["max"] is not None
        assert payout["p25"] <= payout["median"] <= payout["p75"] <= payout["max"], f"Inverted quantiles: {payout}"

        # 3) Also verify coherent single-distribution quantiles when hunt quartiles are absent
        # (falls back purely to h1_hits bounties)
        empty_hunt = {"summary": {"payout_quartiles_usd": {"min": 0, "p25": 0, "median": 0, "p75": 0, "max": 0}}}
        draft_no_q = build_bounty_report_studio_draft(
            kb.tools,
            program="UnknownProg",
            scenario="SSRF to IMDS on AI host",
            vuln_class="SSRF",
            limit=5,
            hunt=empty_hunt,
            validate=True,
        )
        p_no_q = draft_no_q["empirical_payout_usd"]
        assert p_no_q["p25"] is not None and p_no_q["max"] is not None
        assert p_no_q["p25"] <= p_no_q["median"] <= p_no_q["p75"] <= p_no_q["max"]
        assert draft_no_q["cwe_id"] == "CWE-918"


@pytest.mark.synthetic
def test_cli_missing_db_prints_clean_single_line_error_no_traceback(tmp_path: Path) -> None:
    """When BORESIGHT_DB does not exist, CLI exits non-zero with a clean single-line actionable error."""
    missing_db = tmp_path / "does-not-exist" / "boresight.db"
    sarif_file = tmp_path / "sample.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "TestScanner"}},
                        "results": [{"ruleId": "TEST-1", "level": "error", "message": {"text": "SSRF"}}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    env = {**os.environ, "BORESIGHT_DB": str(missing_db), "BORESIGHT_OFFLINE": "1"}
    commands = [
        [str(VENV_CLI), "enrich", str(sarif_file)],
        [str(VENV_CLI), "export", "--target", "bounty-report-studio", "--program", "HackerOne"],
        [str(VENV_CLI), "search", "SSRF"],
    ]
    for cmd in commands:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        assert proc.returncode != 0, f"Expected non-zero exit for {cmd}"
        assert "Traceback (most recent call last):" not in proc.stderr, f"Raw traceback leaked for {cmd}: {proc.stderr}"
        assert "Traceback (most recent call last):" not in proc.stdout
        err_lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
        assert len(err_lines) == 1, f"Expected single-line error for {cmd}, got: {proc.stderr!r}"
        assert "Boresight database not found" in err_lines[0]
        assert "boresight init" in err_lines[0] and "--db" in err_lines[0]
