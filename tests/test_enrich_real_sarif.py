"""Synthetic P0 Real-SARIF CI Gate, Metamorph Dedup & BRS Export Parity Tests (`v0.7.0`).

Validates every P0 interop fix across REAL suite SARIF 2.1.0 & JSON payloads:
  1. SHEARWALL SARIF 2.1.0:
     - `rule.properties["security-severity"]: "9.5"` stays `critical` (NEVER downgraded to `high`!)
       and FAILS `--fail-on critical` (CLI exit 2 / `policy_passed is False`).
     - `level: "warning"` + `security-severity: "3.0"` stays `low` (NEVER inflated to `medium`!)
       and PASSES `--fail-on medium`.
     - `kind: "review"` with `security-severity: "9.5"` & `kevPriority: true` is flagged
       `review_required=True` and does NOT fail `--fail-on critical` unless `include_review=True`.
     - `suppressions` (`status: "accepted"`) and `kind: "pass"` are skipped cleanly.
     - `logicalLocations` fallback and `shearwallControlFingerprint/v1` are preserved.
  2. IRONFORGE SARIF 2.1.0:
     - `TR39_BIDI_OVERRIDE` with `CVE-2021-42574` in `rule.fullDescription.text` and
       `security-severity: "9.5"` resolves `CRITICAL` + extracts `CVE-2021-42574`!
  3. METAMORPH SARIF 2.1.0 (`ruleIndex`, `cveId`, `cweIds`, `cvssV4_0`) & `export --target boresight`
     JSON: verifies zero primary CVE double-counting!
  4. `_render_enrich_sarif()` emits `security-severity`, `precision`, `defaultConfiguration.level`,
     `ruleIndex`, `semanticVersion`, `invocations`, and merged `partialFingerprints`.
  5. `export_ecosystem("bounty-report-studio")` validates against `bounty-report-studio.draft.v1.json`
     AND embeds `bounty_report_studio_report` conforming to `report.schema.json`!
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Dict

import pytest

from conftest import REPO_ROOT, VENV_CLI


def _seed_sarif_db(db_path: Path) -> Path:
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
                901001,
                "Trojan Source bidi override conceals backdoor review check",
                "ironforge-demo",
                "IronForge Demo",
                "critical",
                "resolved",
                12000.0,
                88,
                "Improper Neutralization of Special Elements",
                "CWE-94",
                '["CVE-2021-42574"]',
                9.5,
                "2026-02-10T00:00:00Z",
                "Unicode BiDi override characters hide malicious logic in source review.",
                "PoC using U+202E bidi override in pull request review.",
            ),
        )
        conn.execute(
            """
            INSERT INTO cves(
                id, name, severity, description, vendor, product, cvss, cwe, kev, epss, template_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2021-42574",
                "Trojan Source Bidirectional Unicode Override",
                "critical",
                "Bidirectional Unicode characters allow visually reordering source code tokens.",
                "unicode",
                "compilers",
                9.5,
                "CWE-94",
                0,
                0.42,
                "cves/2021/CVE-2021-42574.yaml",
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
                "Command injection in Palo Alto PAN-OS GlobalProtect gateway.",
                "paloaltonetworks",
                "pan-os",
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
                "Execution",
                "RCE",
                "T1059: Command and Scripting Interpreter",
                "Adversaries abuse command interpreters to execute arbitrary commands.",
                "https://attack.mitre.org/techniques/T1059/",
                "MITRE-ATTACK:T1059",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


def _shearwall_sarif_payload() -> Dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SHEARWALL",
                        "semanticVersion": "0.5.0",
                        "rules": [
                            {
                                "id": "SW-IAM-001",
                                "name": "WildcardIamTrustPolicy",
                                "shortDescription": {"text": "IAM role allows Principal:* AssumeRole"},
                                "help": {"markdown": "Restrict `Principal` to explicit account ARNs (CWE-269)."},
                                "defaultConfiguration": {"level": "error"},
                                "properties": {
                                    "security-severity": "9.5",
                                    "tags": ["CWE-269", "iam", "cis-aws"],
                                },
                            },
                            {
                                "id": "SW-LOG-004",
                                "name": "VerboseAuditRetention",
                                "shortDescription": {"text": "Audit log retention below 90 days"},
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {
                                    "security-severity": "3.0",
                                    "tags": ["CWE-778"],
                                },
                            },
                            {
                                "id": "SW-MAN-002",
                                "name": "ManualBreakGlassVerify",
                                "shortDescription": {"text": "Manual verification required for break-glass MFA"},
                                "defaultConfiguration": {"level": "warning"},
                                "properties": {
                                    "security-severity": "9.5",
                                    "tags": ["CWE-306"],
                                },
                            },
                            {
                                "id": "SW-SUP-003",
                                "name": "AcceptedLegacyCipher",
                                "shortDescription": {"text": "Suppressed legacy TLS exception"},
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"security-severity": "9.8"},
                            },
                            {
                                "id": "SW-PASS-005",
                                "name": "S3PublicAccessBlocked",
                                "shortDescription": {"text": "S3 public access block enabled"},
                                "properties": {"security-severity": "9.0"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SW-IAM-001",
                        "level": "error",
                        "kind": "fail",
                        "message": {"text": "Role prod-admin allows Principal:* AssumeRole"},
                        "locations": [
                            {"logicalLocations": [{"fullyQualifiedName": "aws::iam::role/prod-admin"}]}
                        ],
                        "partialFingerprints": {
                            "shearwallControlFingerprint/v1": "sw-fp-iam-001",
                        },
                        "properties": {
                            "regulations": ["SOC2-CC6.1", "CIS-AWS-1.16"],
                        },
                    },
                    {
                        "ruleId": "SW-LOG-004",
                        "level": "warning",
                        "kind": "fail",
                        "message": {"text": "CloudWatch log group retention set to 14 days"},
                        "locations": [
                            {"logicalLocations": [{"fullyQualifiedName": "aws::logs::/prod/api"}]}
                        ],
                    },
                    {
                        "ruleId": "SW-MAN-002",
                        "level": "warning",
                        "kind": "review",
                        "message": {"text": "Verify hardware FIDO2 key custody for root account"},
                        "locations": [
                            {"logicalLocations": [{"fullyQualifiedName": "aws::iam::root"}]}
                        ],
                        "properties": {
                            "kevPriority": True,
                        },
                    },
                    {
                        "ruleId": "SW-SUP-003",
                        "level": "error",
                        "kind": "fail",
                        "message": {"text": "Suppressed finding must not trigger CI gate"},
                        "suppressions": [{"kind": "inSource", "status": "accepted"}],
                    },
                    {
                        "ruleId": "SW-PASS-005",
                        "level": "none",
                        "kind": "pass",
                        "message": {"text": "Control passed"},
                    },
                ],
            }
        ],
    }


@pytest.mark.synthetic
def test_shearwall_sarif_preserves_critical_low_review_and_suppressions(tmp_path: Path) -> None:
    """P0 regression: SHEARWALL CRITICAL must never downgrade to high, LOW must stay low,
    suppressed/pass skipped, and kind=review non-blocking by default unless include_review=True."""
    from boresight.sdk import BoresightKB

    db_path = _seed_sarif_db(tmp_path / "boresight.db")
    sarif_str = json.dumps(_shearwall_sarif_payload())

    with BoresightKB(db_path) as kb:
        # 1) Full SHEARWALL SARIF with --fail-on critical -> MUST FAIL on SW-IAM-001 (9.5 critical)
        res = kb.enrich_findings(content=sarif_str, fmt="sarif", fail_on="critical")
        summary = res["summary"]
        assert summary["policy_passed"] is False
        assert summary["skipped_suppressed"] == 1
        assert summary["skipped_non_fail"] == 1
        assert summary["review_findings"] == 1

        by_rule = {f["rule_id"]: f for f in res["findings"]}
        # Check CRITICAL preserved (not downgraded to high!)
        crit = by_rule["SW-IAM-001"]
        assert crit["severity"] == "critical"
        assert crit["effective_severity"] == "critical"
        assert crit["target"] == "aws::iam::role/prod-admin"
        assert crit.get("upstream_fingerprints", {}).get("shearwallControlFingerprint/v1") == "sw-fp-iam-001"
        assert "Restrict" in (crit.get("remediation_hint") or "")
        assert "CWE-269" in crit["cwes"]

        # Check LOW preserved (level="warning" + security-severity="3.0" must NOT inflate to medium!)
        low_f = by_rule["SW-LOG-004"]
        assert low_f["severity"] == "low"
        assert low_f["effective_severity"] == "low"

        # Check review finding flagged review_required=True and NOT in default violations
        rev_f = by_rule["SW-MAN-002"]
        assert rev_f["review_required"] is True
        viol_rules = {v.get("rule_id") for v in res["policy_violations"]}
        assert "SW-IAM-001" in viol_rules
        assert "SW-MAN-002" not in viol_rules

        # 2) Only LOW + REVIEW findings -> MUST PASS --fail-on medium & --fail-on critical by default!
        low_and_review = _shearwall_sarif_payload()
        low_and_review["runs"][0]["results"] = [
            r for r in low_and_review["runs"][0]["results"] if r["ruleId"] in {"SW-LOG-004", "SW-MAN-002"}
        ]
        res_pass = kb.enrich_findings(content=json.dumps(low_and_review), fmt="sarif", fail_on="medium")
        assert res_pass["summary"]["policy_passed"] is True, f"LOW/review should pass medium gate: {res_pass['policy_violations']}"

        # 3) Same payload with include_review=True -> MUST FAIL --fail-on critical!
        res_review_gate = kb.enrich_findings(
            content=json.dumps(low_and_review),
            fmt="sarif",
            fail_on="critical",
            include_review=True,
        )
        assert res_review_gate["summary"]["policy_passed"] is False

        # 4) Emitted SARIF 2.1.0 must include security-severity, precision, ruleIndex, semanticVersion, invocations
        out_sarif = res["sarif"]
        run0 = out_sarif["runs"][0]
        assert run0["tool"]["driver"].get("semanticVersion")
        assert isinstance(run0.get("invocations"), list) and len(run0["invocations"]) == 1
        for rule in run0["tool"]["driver"]["rules"]:
            assert "security-severity" in rule["properties"]
            assert rule["properties"].get("precision") in {"very-high", "high", "medium", "low"}
            assert "defaultConfiguration" in rule and "level" in rule["defaultConfiguration"]
        for r_item in run0["results"]:
            assert isinstance(r_item.get("ruleIndex"), int)
        # Merged upstream fingerprint preserved on SW-IAM-001 result
        assert any(
            r_item.get("partialFingerprints", {}).get("shearwallControlFingerprint/v1") == "sw-fp-iam-001"
            for r_item in run0["results"]
        )

    # 5) Real CLI exit code 2 verification for --fail-on critical
    sarif_file = tmp_path / "shearwall.sarif"
    sarif_file.write_text(sarif_str, encoding="utf-8")
    proc = subprocess.run(
        [
            str(VENV_CLI),
            "enrich",
            str(sarif_file),
            "--db",
            str(db_path),
            "--format",
            "sarif",
            "--fail-on",
            "critical",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 2, f"Expected exit 2 on SHEARWALL critical SARIF, got {proc.returncode}: {proc.stderr}"


@pytest.mark.synthetic
def test_ironforge_sarif_extracts_cve_from_full_description_and_preserves_critical(tmp_path: Path) -> None:
    """IRONFORGE TR39_BIDI_OVERRIDE SARIF must stay CRITICAL and extract CVE-2021-42574 from fullDescription."""
    from boresight.sdk import BoresightKB

    db_path = _seed_sarif_db(tmp_path / "boresight.db")
    ironforge_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "IRONFORGE",
                        "semanticVersion": "0.5.0",
                        "rules": [
                            {
                                "id": "TR39_BIDI_OVERRIDE",
                                "shortDescription": {"text": "Unicode BiDi override detected in source file"},
                                "fullDescription": {
                                    "text": "Trojan Source attack vector (CVE-2021-42574, CWE-94) via U+202E override."
                                },
                                "properties": {"security-severity": "9.5"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "TR39_BIDI_OVERRIDE",
                        "level": "error",
                        "message": {"text": "BiDi RLO character found in auth_gate.py:42"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "src/auth_gate.py"}}}
                        ],
                    }
                ],
            }
        ],
    }

    with BoresightKB(db_path) as kb:
        res = kb.enrich_findings(content=json.dumps(ironforge_sarif), fmt="sarif", fail_on="critical")
        assert res["summary"]["policy_passed"] is False
        assert len(res["findings"]) == 1
        f0 = res["findings"][0]
        assert f0["severity"] == "critical"
        assert "CVE-2021-42574" in f0["cves"]
        assert "CWE-94" in f0["cwes"]
        assert f0["target"] == "src/auth_gate.py"


@pytest.mark.synthetic
def test_metamorph_sarif_ruleindex_and_export_json_zero_cve_double_count(tmp_path: Path) -> None:
    """METAMORPH SARIF ruleIndex + properties & JSON export must never double-count primary CVE."""
    from boresight.sdk import BoresightKB

    db_path = _seed_sarif_db(tmp_path / "boresight.db")

    # 1) METAMORPH SARIF using integer ruleIndex and result.properties.{cveId, cweIds, cvssV4_0}
    metamorph_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "METAMORPH",
                        "semanticVersion": "0.5.0",
                        "rules": [
                            {
                                "id": "MM-RCE-001",
                                "shortDescription": {"text": "PAN-OS GlobalProtect Command Injection"},
                                "properties": {"security-severity": "10.0"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleIndex": 0,
                        "level": "error",
                        "message": {"text": "Confirmed exploitability on gateway"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "https://vpn.example.internal"}}}
                        ],
                        "properties": {
                            "cveId": "CVE-2024-3400",
                            "cweIds": ["CWE-77"],
                            "cvssV4_0": 10.0,
                        },
                    }
                ],
            }
        ],
    }

    # 2) METAMORPH boresight export JSON with primary CVE appearing in BOTH kev_and_cve_variants and findings
    metamorph_json = {
        "schema_version": "metamorph.boresight.v1",
        "tool": "metamorph",
        "kev_and_cve_variants": [
            {
                "id": "MM-VAR-1",
                "cve_id": "CVE-2024-3400",
                "cwe_id": "CWE-77",
                "title": "PAN-OS GlobalProtect RCE",
                "severity": "critical",
                "target": "https://vpn.example.internal",
            }
        ],
        "findings": [
            {
                "id": "MM-VAR-1",
                "cve_id": "CVE-2024-3400",
                "cwe_id": "CWE-77",
                "title": "PAN-OS GlobalProtect RCE",
                "severity": "critical",
                "target": "https://vpn.example.internal",
            },
            {
                "id": "MM-VAR-2",
                "cve_id": "CVE-2021-42574",
                "cwe_id": "CWE-94",
                "title": "Trojan Source BiDi Override",
                "severity": "critical",
                "target": "src/main.rs",
            },
        ],
    }

    with BoresightKB(db_path) as kb:
        sarif_res = kb.enrich_findings(content=json.dumps(metamorph_sarif), fmt="sarif", fail_on="kev")
        assert sarif_res["summary"]["policy_passed"] is False
        assert "CVE-2024-3400" in sarif_res["findings"][0]["cves"]
        assert sarif_res["findings"][0]["severity"] == "critical"
        assert sarif_res["findings"][0]["kev_active"] is True
        assert sarif_res["findings"][0].get("cvss_v4") == 10.0

        mm_res = kb.enrich_findings(content=json.dumps(metamorph_json), fmt="metamorph", fail_on="kev")
        # Must deduplicate CVE-2024-3400 so total findings == 2 (NOT 3!)
        assert mm_res["summary"]["total_findings"] == 2
        all_cves = [c for f in mm_res["findings"] for c in f["cves"]]
        assert all_cves.count("CVE-2024-3400") == 1
        assert "CVE-2021-42574" in all_cves


@pytest.mark.synthetic
def test_bounty_report_studio_export_embeds_schema_valid_brs_report(tmp_path: Path) -> None:
    """Verify `export_ecosystem('bounty-report-studio')` validates against draft v1 AND embeds
    a `bounty_report_studio_report` matching `report.schema.json` required fields & enums."""
    from boresight.core.ecosystem import export_ecosystem
    from boresight.sdk import BoresightKB

    db_path = _seed_sarif_db(tmp_path / "boresight.db")
    with BoresightKB(db_path) as kb:
        bundle = export_ecosystem(
            kb,
            target="bounty-report-studio",
            program="IronForge Demo",
            scenario="Trojan Source bidi override",
            vuln_class="RCE",
            limit=3,
            validate=True,
        )

    assert bundle["schema"] == "xonoxitron.bounty-report-studio.draft.v1"
    payload = bundle["payload"]
    assert payload["schema"] == "xonoxitron.bounty-report-studio.draft.v1"
    assert "bounty_report_studio_report" in payload
    brs = payload["bounty_report_studio_report"]

    # Validate exact contract required by bounty-report-studio/schema/report.schema.json
    assert isinstance(brs["dateUtc"], str) and len(brs["dateUtc"]) == 10
    assert brs["programId"] in {"hackerone", "bugcrowd", "intigriti", "yeswehack", "immunefi", "custom"}
    assert brs["vector"] in {"offsec", "crypto"}
    assert isinstance(brs["steps"], list) and len(brs["steps"]) >= 1
    assert isinstance(brs["cvss"], dict) and {"AV", "AC", "PR", "UI", "S", "C", "I", "A"} <= set(brs["cvss"].keys())
    assert isinstance(brs["attest"], dict) and all(brs["attest"][k] is True for k in ("scope", "minimal", "noPii", "cleanup"))
    for req_key in ("program", "cwe", "title", "tldr", "businessImpact", "remediationImmediate", "remediationArch"):
        assert req_key in brs and isinstance(brs[req_key], str) and len(brs[req_key].strip()) > 0
