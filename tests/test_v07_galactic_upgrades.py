"""Synthetic QA suite for Boresight v0.7.0 Galactic Upgrades (G5 Threat Intel & 20-tool MCP).

Covers:
  1. Opt-in `boresight sync --delta` fail-closed offline guard (exit 2 without `--online`),
     `--dry-run` zero-network plan, and `--source-dir` offline shuttle writing `delta_cve_overlay`
     + `delta_sync_runs` into split `BORESIGHT_STATE_DB` while keeping base `boresight.db`
     strictly read-only AND signing a verified Receipt Ledger v3 (`hmac-sha256-v3`) entry!
  2. Expanded defensive scanner parsers (`shearwall`, `trivy`, `semgrep`, `checkov`, `checksec`)
     tested with both explicit `--format` and `auto` detection.
  3. New tools (`boresight_profile_target`, `boresight_correlate_attack_chain`,
     `boresight_sync_status`, `boresight_export_metamorph_seed`) across SDK, AsyncSDK,
     REST v1 (`/api/v1/profile`, `/api/v1/correlate`), HTTP MCP, and Stdio MCP.
  4. MCP 20-tool Full vs 10-tool Core profile (`--profile core|full` & `?profile=core|full`),
     non-core tool rejection under `core` profile, and `2025-11-25` + `2025-06-18` negotiation.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import REPO_ROOT, VENV_CLI


def _seed_v07_db(db_path: Path) -> Path:
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, substate, bounty, votes,
                weakness, cwe_id, cve_ids, cvss_score, disclosed_at, summary, body
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                701001,
                "SSRF via nginx proxy_pass to AWS IMDS yields IAM credentials",
                "acme",
                "AcmeCorp",
                "critical",
                "resolved",
                15000.0,
                210,
                "Server-Side Request Forgery (SSRF)",
                "CWE-918",
                '["CVE-2024-3400"]',
                9.8,
                "2026-01-20T00:00:00Z",
                "Nginx SSRF pivot to 169.254.169.254 metadata endpoint.",
                "Chained SSRF to cloud metadata privilege escalation.",
            ),
        )
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, substate, bounty, votes,
                weakness, cwe_id, cve_ids, cvss_score, disclosed_at, summary, body
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                701002,
                "GraphQL IDOR exposes other tenant billing invoices",
                "acme",
                "AcmeCorp",
                "high",
                "resolved",
                5000.0,
                84,
                "Improper Access Control - Generic",
                "CWE-639",
                "[]",
                8.1,
                "2026-02-05T00:00:00Z",
                "GraphQL query skips tenant ownership check.",
                "Replace invoiceId with victim UUID.",
            ),
        )
        conn.execute(
            """
            INSERT INTO cves(
                id, name, severity, description, vendor, product, cvss, cwe, kev, epss, template_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2024-3400",
                "PAN-OS GlobalProtect Command Injection",
                "critical",
                "Command injection in nginx/gateway edge appliance.",
                "paloaltonetworks",
                "nginx-gateway",
                10.0,
                "CWE-77",
                1,
                0.97,
                "cves/2024/CVE-2024-3400.yaml",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "MITRE-ATTACK",
                "Credential Access",
                "SSRF",
                "T1552.005: Cloud Instance Metadata API",
                "Adversaries abuse SSRF to query cloud instance metadata.",
                "https://attack.mitre.org/techniques/T1552/005/",
                "MITRE-ATTACK:T1552.005",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "OWASP-CheatSheets",
                "SSRF Prevention",
                "SSRF",
                "SSRF_Prevention.md",
                "Enforce IMDSv2 hop limit=1 and egress allowlists.",
                "https://cheatsheetseries.owasp.org/",
                "OWASP-CheatSheets:SSRF",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


@pytest.mark.synthetic
def test_opt_in_delta_sync_fail_closed_and_split_state_db_shuttle(tmp_path: Path) -> None:
    """Verify `boresight sync --delta` fails closed offline, supports `--dry-run`, and ingests
    offline `--source-dir` shuttle overlays into split state DB + signed Receipt Ledger v3."""
    from boresight.core.db import Database
    from boresight.engine.receipts import verify_chain

    corpus_db = _seed_v07_db(tmp_path / "corpus.db")
    state_db = tmp_path / "state.db"

    # 1) Fail closed without --online or --source-dir (exit code 2!)
    proc_closed = subprocess.run(
        [str(VENV_CLI), "sync", "--delta", "--db", str(corpus_db), "--state-db", str(state_db)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_closed.returncode == 2
    assert "--online" in proc_closed.stderr or "--online" in proc_closed.stdout

    # 2) Dry-run succeeds with 0 network calls and 0 DB writes
    proc_dry = subprocess.run(
        [str(VENV_CLI), "sync", "--delta", "--dry-run", "--db", str(corpus_db), "--state-db", str(state_db), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_dry.returncode == 0, proc_dry.stderr
    dry_payload = json.loads(proc_dry.stdout)
    assert dry_payload["dry_run"] is True and dry_payload["mode"] == "dry_run"

    # 3) Local offline shuttle (`--source-dir`) writes overlay into state_db while corpus_db stays untouched
    shuttle = tmp_path / "shuttle"
    shuttle.mkdir()
    (shuttle / "kev.json").write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-99999",
                        "vendorProject": "Acme",
                        "product": "EdgeProxy",
                        "vulnerabilityName": "Acme EdgeProxy Auth Bypass",
                        "shortDescription": "Zero-day authentication bypass in EdgeProxy.",
                        "dateAdded": "2026-12-27",
                        "requiredAction": "Apply hotfix 2.4.1 immediately.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (shuttle / "epss.csv").write_text(
        "#model_version:v2026.12.27\ncve,epss,percentile\nCVE-2026-99999,0.912,0.99\n",
        encoding="utf-8",
    )

    corpus_mtime_before = corpus_db.stat().st_mtime_ns
    proc_shuttle = subprocess.run(
        [
            str(VENV_CLI),
            "sync",
            "--delta",
            "--source-dir",
            str(shuttle),
            "--db",
            str(corpus_db),
            "--state-db",
            str(state_db),
            "--json",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_shuttle.returncode == 0, proc_shuttle.stderr
    sync_out = json.loads(proc_shuttle.stdout)
    assert sync_out["ok"] is True
    assert sync_out["mode"] == "local_delta_dir"
    assert sync_out["items_upserted"] >= 1
    assert sync_out["receipt"] and sync_out["receipt"]["hmac_alg"] == "hmac-sha256-v3"
    # Base corpus DB must not have been modified
    assert corpus_db.stat().st_mtime_ns == corpus_mtime_before

    # Verify overlay rows + cryptographic receipt chain in split state DB
    db = Database(db_path=corpus_db, state_db_path=state_db, readonly=True)
    try:
        row = db.state_fetchone("SELECT cve_id, kev, epss FROM delta_cve_overlay WHERE cve_id = ?", ("CVE-2026-99999",))
        assert row is not None and int(row["kev"]) == 1 and float(row["epss"]) == pytest.approx(0.912, abs=1e-4)
        chain = verify_chain(db)
        assert chain["chain_valid"] is True and chain["checked"] >= 1
    finally:
        db.close()


@pytest.mark.synthetic
def test_five_new_defensive_scanner_parsers_auto_and_explicit(tmp_path: Path) -> None:
    """Verify Trivy, Semgrep, Checkov, Checksec, and Shearwall JSON parsers (auto + explicit)."""
    from boresight.sdk import BoresightKB

    db_path = _seed_v07_db(tmp_path / "boresight.db")

    trivy_json = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "ghcr.io/acme/api:1.2.3",
            "Results": [
                {
                    "Target": "ghcr.io/acme/api (debian 12)",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-3400",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.11",
                            "FixedVersion": "3.0.14",
                            "Severity": "CRITICAL",
                            "Title": "OpenSSL/Edge Gateway RCE",
                            "CweIDs": ["CWE-77"],
                        }
                    ],
                }
            ],
        }
    )

    semgrep_json = json.dumps(
        {
            "version": "1.99.0",
            "results": [
                {
                    "check_id": "python.lang.security.audit.ssrf-requests",
                    "path": "app/webhook.py",
                    "start": {"line": 88},
                    "extra": {
                        "message": "User-controlled URL passed to requests.get without SSRF allowlist",
                        "severity": "ERROR",
                        "metadata": {
                            "cwe": ["CWE-918: Server-Side Request Forgery (SSRF)"],
                            "impact": "HIGH",
                        },
                    },
                }
            ],
        }
    )

    checkov_json = json.dumps(
        {
            "check_type": "terraform",
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_79",
                        "check_name": "Ensure Instance Metadata Service Version 1 is not enabled",
                        "file_path": "/infra/ec2.tf",
                        "resource": "aws_instance.edge",
                        "severity": "HIGH",
                        "guideline": "Enforce http_tokens = required (IMDSv2).",
                    }
                ]
            },
        }
    )

    checksec_json = json.dumps(
        {
            "/usr/local/bin/edge-worker": {
                "relro": "partial",
                "canary": "no",
                "nx": "disabled",
                "pie": "no",
                "rpath": "no",
                "runpath": "no",
                "fortify_source": "no",
            }
        }
    )

    shearwall_json = json.dumps(
        {
            "tool": "shearwall",
            "findings": [
                {
                    "control_id": "SW-K8S-012",
                    "title": "Privileged container allowed in prod namespace",
                    "severity": "critical",
                    "resource": "k8s::prod/deploy/edge",
                    "cwe_id": "CWE-250",
                    "remediation": "Set securityContext.privileged=false.",
                }
            ],
        }
    )

    samples = [
        ("trivy", trivy_json, "CVE-2024-3400", "critical"),
        ("semgrep", semgrep_json, None, "high"),
        ("checkov", checkov_json, None, "high"),
        ("checksec", checksec_json, None, "high"),
        ("shearwall", shearwall_json, None, "critical"),
    ]

    with BoresightKB(db_path) as kb:
        for expected_fmt, payload, expected_cve, expected_sev in samples:
            auto_res = kb.enrich_findings(content=payload, fmt="auto")
            assert auto_res["format_detected"] == expected_fmt, f"auto-detect failed for {expected_fmt}: {auto_res['format_detected']}"
            assert auto_res["summary"]["total_findings"] >= 1
            f0 = auto_res["findings"][0]
            assert f0["severity"] == expected_sev
            if expected_cve:
                assert expected_cve in f0["cves"]

            explicit_res = kb.enrich_findings(content=payload, fmt=expected_fmt)
            assert explicit_res["summary"]["total_findings"] >= 1


@pytest.mark.synthetic
def test_new_v07_tools_mcp_20_full_vs_10_core_profile_and_protocol_negotiation(tmp_path: Path) -> None:
    """Verify 20-tool full MCP, 10-tool core profile filtering, 2025-11-25 & 2025-06-18
    negotiation, REST /api/v1/{profile,correlate}, and SDK/AsyncSDK methods."""
    from boresight.config import BoresightSettings
    from boresight.main import create_app
    from boresight.sdk import AsyncBoresightKB, BoresightKB

    db_path = _seed_v07_db(tmp_path / "boresight.db")

    # 1) Sync + Async SDK coverage for the 3 new helper methods
    with BoresightKB(db_path) as kb:
        prof = kb.profile_target("AcmeCorp", technologies=["nginx-gateway", "graphql"], ports=[443, 8080])
        assert prof["risk_score"] > 0 and prof["risk_tier"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert prof["summary"]["kev_matches"] >= 1

        chain = kb.correlate_attack_chain("SSRF to AWS IMDS metadata")
        assert len(chain["chain_stages"]) == 4

        sync_st = kb.sync_status()
        assert sync_st["offline_default"] is True
        assert "overlay_cves" in sync_st["delta_overlay"]

    async def _run_async() -> None:
        async with AsyncBoresightKB(db_path) as akb:
            p = await akb.profile_target("AcmeCorp", technologies=["nginx-gateway"])
            c = await akb.correlate_attack_chain("SSRF")
            s = await akb.sync_status()
            assert p["risk_score"] > 0
            assert len(c["chain_stages"]) == 4
            assert s["offline_default"] is True

    asyncio.run(_run_async())

    # 2) REST endpoints & HTTP MCP (2025-11-25 + 2025-06-18 + ?profile=full|core)
    cfg = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=cfg)
    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        r_prof = client.post(
            "/api/v1/profile",
            json={"target": "AcmeCorp", "technologies": ["nginx-gateway"], "ports": [443]},
        )
        assert r_prof.status_code == 200 and r_prof.json()["risk_score"] > 0

        r_corr = client.post("/api/v1/correlate", json={"seed": "SSRF IMDS"})
        assert r_corr.status_code == 200 and len(r_corr.json()["chain_stages"]) == 4

        # Negotiate 2025-11-25 and 2025-06-18 cleanly
        for proto in ("2025-11-25", "2025-06-18"):
            r_init = client.post(
                "/api/mcp",
                headers={"Origin": "http://127.0.0.1:8787"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": proto}},
            )
            assert r_init.status_code == 200
            assert r_init.json()["result"]["protocolVersion"] == proto

        # Full profile advertises 20 tools (all with outputSchema)
        r_full = client.post(
            "/api/mcp?profile=full",
            headers={"Origin": "http://127.0.0.1:8787"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        full_tools = r_full.json()["result"]["tools"]
        assert len(full_tools) == 20
        assert all(isinstance(t.get("outputSchema"), dict) for t in full_tools)

        # Call all 4 new tools over HTTP MCP
        for call_id, (tname, targs) in enumerate(
            [
                ("boresight_profile_target", {"target": "AcmeCorp", "technologies": ["nginx-gateway"]}),
                ("boresight_correlate_attack_chain", {"seed": "SSRF IMDS"}),
                ("boresight_sync_status", {}),
                ("boresight_export_metamorph_seed", {"scenario": "SSRF", "limit": 2}),
            ],
            10,
        ):
            rc = client.post(
                "/api/mcp",
                headers={"Origin": "http://127.0.0.1:8787"},
                json={"jsonrpc": "2.0", "id": call_id, "method": "tools/call", "params": {"name": tname, "arguments": targs}},
            )
            assert rc.status_code == 200 and rc.json()["result"]["isError"] is False, f"{tname} failed: {rc.text}"

        # Core profile advertises exactly 10 tools & blocks non-core tool
        r_core = client.post(
            "/api/mcp?profile=core",
            headers={"Origin": "http://127.0.0.1:8787"},
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        )
        core_tools = r_core.json()["result"]["tools"]
        assert len(core_tools) == 10
        core_names = {t["name"] for t in core_tools}
        assert "boresight_profile_target" in core_names
        assert "boresight_export_metamorph_seed" not in core_names

        r_blocked = client.post(
            "/api/mcp?profile=core",
            headers={"Origin": "http://127.0.0.1:8787"},
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "boresight_export_metamorph_seed", "arguments": {"scenario": "SSRF"}},
            },
        )
        assert r_blocked.status_code == 200
        blk_body = r_blocked.json()
        assert "error" in blk_body or blk_body.get("result", {}).get("isError") is True

    # 3) Stdio MCP `--profile core` vs `--profile full`
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ]
    ) + "\n"
    for prof_name, expected_cnt in (("full", 20), ("core", 10)):
        proc = subprocess.run(
            [str(VENV_CLI), "mcp-stdio", "--db", str(db_path), "--readonly", "--profile", prof_name],
            input=req_lines,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        replies = {r["id"]: r for r in (json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip())}
        assert replies[1]["result"]["protocolVersion"] == "2025-11-25"
        assert len(replies[2]["result"]["tools"]) == expected_cnt
