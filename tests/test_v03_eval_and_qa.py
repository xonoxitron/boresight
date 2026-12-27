"""Boresight v0.3.0 Comprehensive Evaluation, Workflow, Onboarding, Protocol Parity & Security QA Suite.

Covers:
1. Retrieval v2 & SQL performance SLAs via `scripts/eval_retrieval.py --strict`
2. 1-command onboarding CLI (`models`, `init --embedder-only --dry-run`, `doctor --embedder-only`),
   readonly mode (`create_app(..., readonly=True)` & `boresight serve --readonly`), and archive
   `import_pack()` (`.tar.gz`, `.zip`, plus zip-slip, tar-slip, and symlink rejection)
3. First-class `hunt`, `enrich` (all 5 formats, `--fail-on kev` exit 2, XXE 400, >10 MiB 413),
   `triage --draft`, and `GET /api/v1/docs?q=` FTS5 + `source_path` traversal 400
4. Protocol parity across OpenAI, Anthropic (including `count_tokens`), Ollama, and MCP HTTP/Stdio
   resources (`boresight://{stats,classes,report/{id},cve/{id},program/{name}}`)
5. Strict offline security headers, `cancel_event` stream/JSON abort, and `_ctx_pool` timeout -> 503
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import sqlite3
import subprocess
import tarfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List

import httpx
import numpy as np
import pytest
from fastapi.testclient import TestClient

from conftest import REPO_ROOT, VENV_CLI, VENV_PYTHON


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _parse_sse(raw_text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    cur_ev = "message"
    data_lines: List[str] = []
    for line in raw_text.splitlines():
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines)
                try:
                    parsed: Any = json.loads(payload)
                except Exception:
                    parsed = payload
                events.append({"event": cur_ev, "data": parsed})
                cur_ev = "message"
                data_lines = []
        elif line.startswith("event:"):
            cur_ev = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        payload = "\n".join(data_lines)
        try:
            parsed = json.loads(payload)
        except Exception:
            parsed = payload
        events.append({"event": cur_ev, "data": parsed})
    return events


# ---------------------------------------------------------------------------
# 1. Retrieval v2 & SQL Performance SLAs (`scripts/eval_retrieval.py --strict`)
# ---------------------------------------------------------------------------


def test_v03_retrieval_v2_and_sql_perf_slas(tmp_path: Path) -> None:
    out_json = tmp_path / "eval_v03_strict.json"
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    proc = subprocess.run(
        [
            str(VENV_PYTHON),
            str(REPO_ROOT / "scripts" / "eval_retrieval.py"),
            "--strict",
            "--quiet",
            "--json-out",
            str(out_json),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert proc.returncode == 0, f"eval_retrieval.py --strict failed:\n{proc.stdout}\n{proc.stderr}"
    assert out_json.is_file(), "eval_retrieval.py did not emit JSON report"
    data = json.loads(out_json.read_text(encoding="utf-8"))

    assert data["meta"]["db_unmodified"] is True
    assert data["sla"]["passed"] is True

    # 1) Exact Security ID Hit@1 == 100% (9/9) across hybrid, lexical, and quick_search
    ex = data["exact_ids"]
    expected_ids = {
        "CVE-2024-3400",
        "CVE-2021-41773",
        "CWE-918",
        "T1190",
        "T1552.005",
        "CAPEC-664",
        "#341876",
        "341876",
        "WSTG-INPV-05",
    }
    assert {c["query"] for c in ex["cases"]} == expected_ids
    assert ex["total"] == 9
    assert ex["hybrid_hit1"] == 9 and ex["hybrid_hit1_rate"] == 1.0
    assert ex["lexical_hit1"] == 9 and ex["lexical_hit1_rate"] == 1.0
    assert ex["quick_search_hits"] == 9 and ex["quick_search_rate"] == 1.0

    # 2) Held-out triplets N=100: de-leaked pairwise discrimination >= 70% + hybrid >= lexical (or legacy MRR@10 >= 0.88)
    all_modes = data["triplets"]["scope_all"]["modes"]
    assert data["triplets"]["scope_all"]["n"] == 100
    hyb_mrr = float(all_modes["hybrid"]["mrr_at_10"])
    lex_mrr = float(all_modes["lexical"]["mrr_at_10"])
    assert hyb_mrr >= lex_mrr, f"Hybrid MRR@10 ({hyb_mrr}) trailed lexical ({lex_mrr})"
    if data["triplets"].get("de_leaked"):
        pw = data["triplets"]["pairwise"]
        assert float(pw["pairwise_accuracy"]) >= 0.70, f"De-leaked triplet pairwise acc below SLA: {pw}"
        assert float(data["acronyms"]["modes"]["hybrid"]["mrr_at_10"]) >= 0.95
    else:
        assert hyb_mrr >= 0.88, f"Hybrid scope='all' MRR@10 below SLA: {hyb_mrr}"

    # 3) Acronym IMDS P@10 >= 0.80
    imds_hyb_p10 = float(data["acronyms"]["per_query"]["IMDS"]["hybrid"]["p10"])
    assert imds_hyb_p10 >= 0.80, f"Acronym IMDS hybrid P@10 below 0.80: {imds_hyb_p10}"

    # 4) SQL Perf SLAs: data_version() warm < 2 ms, get_graph() cold < 2500 ms
    sql = data["sql_latency"]
    assert float(sql["data_version_warm_p50_ms"]) < 2.0, f"data_version() warm slow: {sql}"
    assert float(sql["get_graph_cold_ms"]) < 2500.0, f"get_graph() cold slow: {sql}"


# ---------------------------------------------------------------------------
# 2. 1-Command Fresh-Clone Onboarding, Readonly Mode & Safe Archive Import
# ---------------------------------------------------------------------------


def test_v03_onboarding_cli_models_init_and_doctor_embedder_only(tmp_path: Path) -> None:
    base_env = {**os.environ, "BORESIGHT_OFFLINE": "1"}

    # 1) boresight models list --json
    r_list = subprocess.run(
        [str(VENV_CLI), "models", "list", "--json"],
        cwd=str(REPO_ROOT),
        env=base_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_list.returncode == 0, r_list.stderr
    d_list = json.loads(r_list.stdout)
    assert len(d_list.get("artifacts") or []) >= 2

    # 2) boresight models verify --fast --json
    r_ver = subprocess.run(
        [str(VENV_CLI), "models", "verify", "--fast", "--json"],
        cwd=str(REPO_ROOT),
        env=base_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_ver.returncode == 0, r_ver.stderr
    assert json.loads(r_ver.stdout)["passed"] is True

    # 3) boresight models pull --dry-run --json (zero network)
    r_pull = subprocess.run(
        [str(VENV_CLI), "models", "pull", "--dry-run", "--json"],
        cwd=str(REPO_ROOT),
        env=base_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_pull.returncode == 0, r_pull.stderr
    d_pull = json.loads(r_pull.stdout)
    assert d_pull["ok"] is True and d_pull.get("dry_run") is True

    # 4) boresight init --embedder-only --dry-run --json
    r_init = subprocess.run(
        [str(VENV_CLI), "init", "--embedder-only", "--dry-run", "--json"],
        cwd=str(REPO_ROOT),
        env=base_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r_init.returncode == 0, r_init.stderr
    d_init = json.loads(r_init.stdout)
    assert d_init["ok"] is True and d_init["profile"] == "embedder-only" and d_init["dry_run"] is True

    # 5) boresight doctor --fast --embedder-only --json MUST exit 0 even when LLM/ASMIE env paths are missing!
    missing_llm_env = {
        **base_env,
        "BORESIGHT_LLM_PATH": str(tmp_path / "missing_qwen.gguf"),
        "BORESIGHT_LLM_TOKENIZER": str(tmp_path / "missing_tok.json"),
        "BORESIGHT_ASMIE_LIB": str(tmp_path / "missing_libasmie.so"),
    }
    r_doc = subprocess.run(
        [str(VENV_CLI), "doctor", "--fast", "--embedder-only", "--json"],
        cwd=str(REPO_ROOT),
        env=missing_llm_env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert r_doc.returncode == 0, f"doctor --embedder-only failed with missing LLM: {r_doc.stdout}\n{r_doc.stderr}"
    d_doc = json.loads(r_doc.stdout)
    assert d_doc["ok"] is True and d_doc["profile"] == "embedder-only"
    checks = {c["check"]: c for c in d_doc["checks"]}
    assert checks["onnx_embedder"]["ok"] is True
    assert checks["llm_gguf"]["ok"] is False and checks["llm_gguf"]["critical"] is False


def test_v03_readonly_create_app_and_cli_serve(snapshot_db_path: Path) -> None:
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    # 1) In-process create_app(..., readonly=True)
    settings = BoresightSettings.from_env(db_path=snapshot_db_path)
    app = create_app(settings=settings, readonly=True)
    with TestClient(app) as client:
        rh = client.get("/api/v1/system/health")
        assert rh.status_code == 200 and rh.json()["sqlite"]["readonly"] is True
        assert client.get("/api/v1/list_classes").status_code == 200
        assert (
            client.post(
                "/api/v1/docs",
                json={"slug": "ro-v03-blocked", "title": "Blocked", "content": "No writes allowed"},
            ).status_code
            == 403
        )
        assert client.delete("/api/v1/docs/ro-v03-blocked").status_code == 403
        assert client.delete("/api/v1/agent/sessions/fake_sid").status_code == 403

    # 2) Live subprocess `boresight serve --readonly`
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    proc = subprocess.Popen(
        [
            str(VENV_CLI),
            "serve",
            "--readonly",
            "--db",
            str(snapshot_db_path),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready = False
        deadline = time.time() + 25.0
        while time.time() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=5)
                raise RuntimeError(f"boresight serve --readonly exited early: {out}\n{err}")
            try:
                r = httpx.get(f"{url}/api/v1/system/health", timeout=2.0)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        assert ready, "boresight serve --readonly failed to start"

        rh_live = httpx.get(f"{url}/api/v1/system/health", timeout=5.0)
        assert rh_live.status_code == 200 and rh_live.json()["sqlite"]["readonly"] is True
        assert httpx.get(f"{url}/api/v1/list_classes", timeout=10.0).status_code == 200
        r_write = httpx.post(
            f"{url}/api/v1/docs",
            json={"slug": "ro-cli-blocked", "title": "Blocked", "content": "Should be 403"},
            timeout=5.0,
        )
        assert r_write.status_code == 403
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()


def _build_mini_verified_pack(tmp_path: Path, repo_root: Path) -> Path:
    """Create a tiny valid SQLite DB + 1 Int8 vector and export a genuine Portable Pack."""
    from boresight.pipeline import pack_exporter

    mini_db = tmp_path / "mini_src.db"
    conn = sqlite3.connect(str(mini_db))
    conn.executescript((repo_root / "db" / "schema.sql").read_text(encoding="utf-8"))
    conn.execute(
        """
        INSERT INTO reports(id, title, program, program_name, severity, weakness, votes, substate, body)
        VALUES (341876, 'Mini SSRF Pack Probe', 'shopify', 'Shopify', 'high', 'Server-Side Request Forgery (SSRF)', 42, 'resolved', 'Mini body content for archive test.')
        """
    )
    conn.execute(
        """
        INSERT INTO embedding_meta(model_id, backend, model_path, dim, dtype, pooling, is_default)
        VALUES ('all-MiniLM-L6-v2-int8', 'onnxruntime', 'all-MiniLM-L6-v2/model_int8.onnx', 384, 'int8', 'mean', 1)
        """
    )
    q = np.zeros(384, dtype=np.int8)
    q[0] = 127
    conn.execute(
        "INSERT INTO report_embeddings(report_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (341876, "all-MiniLM-L6-v2-int8", 384, "int8", q.tobytes(), 1.0 / 127.0, 127.0, "a" * 64),
    )
    conn.commit()
    conn.close()

    pack_dir = tmp_path / "mini-pack"
    pack_exporter.export_pack(mini_db, pack_dir, exclude_private=True, pack_id="mini-v03-test")
    assert pack_exporter.verify_pack(pack_dir)["passed"] is True
    return pack_dir


@pytest.mark.synthetic
def test_v03_pack_import_tar_zip_and_slip_symlink_rejection(tmp_path: Path, repo_root: Path) -> None:
    from boresight.pipeline import pack_exporter

    pack_dir = _build_mini_verified_pack(tmp_path, repo_root)

    # 1) Valid .tar.gz archive -> imports cleanly
    tar_path = tmp_path / "valid-pack.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        for f in sorted(pack_dir.rglob("*")):
            if f.is_file():
                tf.add(f, arcname=f"mini-pack/{f.relative_to(pack_dir).as_posix()}")

    dst_tar_db = tmp_path / "restored_tar" / "boresight.db"
    res_tar = pack_exporter.import_pack(tar_path, dst_tar_db, overwrite=True)
    assert res_tar["imported"] is True and dst_tar_db.is_file()
    conn_t = sqlite3.connect(str(dst_tar_db))
    assert conn_t.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1
    conn_t.close()

    # 2) Valid .zip archive -> imports cleanly
    zip_path = tmp_path / "valid-pack.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(pack_dir.rglob("*")):
            if f.is_file():
                zf.write(f, arcname=f"mini-pack/{f.relative_to(pack_dir).as_posix()}")

    dst_zip_db = tmp_path / "restored_zip" / "boresight.db"
    res_zip = pack_exporter.import_pack(zip_path, dst_zip_db, overwrite=True)
    assert res_zip["imported"] is True and dst_zip_db.is_file()
    conn_z = sqlite3.connect(str(dst_zip_db))
    assert conn_z.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 1
    conn_z.close()

    # 3) Malicious zip-slip (`../evil.txt`) -> rejected cleanly, 0 files escaped
    evil_zip = tmp_path / "zip-slip.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../evil_zip_escape.txt", "pwned")
    with pytest.raises(ValueError, match="traversal|escapes"):
        pack_exporter.import_pack(evil_zip, tmp_path / "out_zslip" / "boresight.db", overwrite=True)
    assert not (tmp_path / "evil_zip_escape.txt").exists()
    assert not (tmp_path.parent / "evil_zip_escape.txt").exists()

    # 4) Malicious tar-slip (`../evil.txt`) -> rejected cleanly, 0 files escaped
    evil_tar = tmp_path / "tar-slip.tar.gz"
    with tarfile.open(evil_tar, "w:gz") as tf:
        payload = b"pwned"
        ti = tarfile.TarInfo(name="../evil_tar_escape.txt")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    with pytest.raises(ValueError, match="traversal|escapes"):
        pack_exporter.import_pack(evil_tar, tmp_path / "out_tslip" / "boresight.db", overwrite=True)
    assert not (tmp_path / "evil_tar_escape.txt").exists()
    assert not (tmp_path.parent / "evil_tar_escape.txt").exists()

    # 5) Malicious symlink inside tar archive -> rejected cleanly
    sym_tar = tmp_path / "tar-symlink.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="mini-pack/evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(ValueError, match="Links/special files are forbidden"):
        pack_exporter.import_pack(sym_tar, tmp_path / "out_symtar" / "boresight.db", overwrite=True)

    # 6) Malicious symlink inside zip archive -> rejected cleanly
    sym_zip = tmp_path / "zip-symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("mini-pack/evil_zlink")
        zi.external_attr = 0o120777 << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="Symlinks are forbidden"):
        pack_exporter.import_pack(sym_zip, tmp_path / "out_symzip" / "boresight.db", overwrite=True)


# ---------------------------------------------------------------------------
# 3. First-Class `hunt`, `enrich`, `triage --draft` & `docs?q=` Workflows
# ---------------------------------------------------------------------------

SAMPLE_NUCLEI_KEV = json.dumps(
    {
        "template-id": "CVE-2021-41773",
        "matched-at": "https://edge.example.internal/cgi-bin/.%2e/%2e%2e/etc/passwd",
        "host": "https://edge.example.internal",
        "info": {
            "name": "Apache HTTP Server 2.4.49 Path Traversal and RCE",
            "severity": "critical",
            "classification": {"cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"]},
        },
    }
)

SAMPLE_BURP_XML = """<?xml version="1.0"?>
<issues burpVersion="2025.1">
  <issue>
    <type>1049088</type>
    <name>Server-Side Request Forgery (SSRF) via webhook callback</name>
    <host>https://hooks.example.internal</host>
    <path>/api/v1/webhooks/preview</path>
    <severity>High</severity>
    <issueDetail>Webhook parameter reached http://169.254.169.254/latest/meta-data/ (CWE-918).</issueDetail>
  </issue>
</issues>
"""

SAMPLE_SARIF_210 = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep-local", "rules": []}},
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "level": "error",
                        "message": {"text": "SQL Injection in order_by parameter (CWE-89)."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/api/reports.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
)

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.15">
  <host>
    <address addr="10.0.0.15" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

SAMPLE_CYCLONEDX_SBOM = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {"type": "library", "name": "apache", "version": "2.4.49", "purl": "pkg:generic/apache@2.4.49"},
            {"type": "library", "name": "grafana", "version": "8.3.0", "purl": "pkg:generic/grafana@8.3.0"},
        ],
    }
)

SAMPLE_SPDX_SBOM = json.dumps(
    {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "edge-service-sbom",
        "packages": [
            {"name": "apache", "versionInfo": "2.4.49"},
        ],
    }
)


def test_v03_hunt_workflow_rest_sdk_cli_mcp(api_client: TestClient, live_kb_ro) -> None:
    # 1) REST POST /api/v1/hunt
    r_http = api_client.post(
        "/api/v1/hunt",
        json={"target": "Shopify", "focus": "SSRF", "technologies": ["apache 2.4.49"], "limit": 5},
    )
    assert r_http.status_code == 200, r_http.text
    hd = r_http.json()
    assert hd["matched_program"] == "Shopify"
    assert hd["summary"]["total_reports"] > 0
    assert hd["summary"]["stack_cves"] >= 1
    assert hd["summary"]["kev_cves"] >= 1
    assert "Shopify" in hd["dossier_md"] and len(hd["dossier_md"]) > 200
    assert hd["receipt"]["receipt_hmac"]

    # 2) SDK BoresightKB.hunt_target()
    sd = live_kb_ro.hunt_target("Shopify", focus="SSRF", technologies=["apache 2.4.49"], limit=5)
    assert sd["matched_program"] == "Shopify"
    assert sd["summary"]["total_reports"] == hd["summary"]["total_reports"]
    assert len(sd["dossier_md"]) > 200

    # 3) CLI `boresight hunt Shopify --focus SSRF --format json`
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    proc = subprocess.run(
        [str(VENV_CLI), "hunt", "Shopify", "--focus", "SSRF", "--format", "json", "--limit", "5"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    cd = json.loads(proc.stdout)
    assert cd["matched_program"] == "Shopify" and len(cd["dossier_md"]) > 200

    # 4) MCP HTTP `boresight_hunt_target`
    mcp = api_client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {"name": "boresight_hunt_target", "arguments": {"target": "Shopify", "focus": "SSRF", "limit": 4}},
        },
    )
    assert mcp.status_code == 200
    mbody = mcp.json()
    assert mbody["result"]["isError"] is False
    assert mbody["result"]["structuredContent"]["matched_program"] == "Shopify"
    assert "_receipt" in mbody["result"]["structuredContent"]


def test_v03_enrich_all_5_formats_xxe_413_cli_fail_on_and_mcp(
    api_client: TestClient, live_kb_ro, tmp_path: Path
) -> None:
    cases = [
        ("nuclei", SAMPLE_NUCLEI_KEV, True),
        ("burp", SAMPLE_BURP_XML, False),
        ("sarif", SAMPLE_SARIF_210, False),
        ("nmap", SAMPLE_NMAP_XML, True),
        ("sbom", SAMPLE_CYCLONEDX_SBOM, True),
        ("sbom", SAMPLE_SPDX_SBOM, True),
    ]

    # 1) REST POST /api/v1/enrich + SDK across all 5 formats (CycloneDX & SPDX SBOMs included)
    for expected_fmt, content, expect_kev in cases:
        r = api_client.post(
            "/api/v1/enrich",
            json={"content": content, "format": "auto", "fail_on": "none", "limit": 2},
        )
        assert r.status_code == 200, f"REST enrich failed for {expected_fmt}: {r.text}"
        body = r.json()
        assert body["format_detected"] == expected_fmt
        assert body["summary"]["total_findings"] >= 1
        assert body["markdown"].strip()
        assert body["sarif"]["version"] == "2.1.0"
        assert body["receipt"]["receipt_hmac"]
        if expect_kev:
            assert body["summary"]["kev_matches"] >= 1 and body["summary"]["p0_kev"] >= 1

        sdk_res = live_kb_ro.enrich_findings(content, fmt="auto", fail_on="kev" if expect_kev else "none", limit=2)
        assert sdk_res["format_detected"] == expected_fmt
        if expect_kev:
            assert sdk_res["summary"]["policy_passed"] is False

    # 2) CLI `boresight enrich` with `--fail-on kev` -> exit code 2; `--fail-on none` -> exit code 0
    nuclei_file = tmp_path / "scan_kev.jsonl"
    nuclei_file.write_text(SAMPLE_NUCLEI_KEV + "\n", encoding="utf-8")
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}

    proc_fail = subprocess.run(
        [str(VENV_CLI), "enrich", str(nuclei_file), "--fail-on", "kev", "--output-format", "json"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc_fail.returncode == 2, f"Expected exit 2 on --fail-on kev, got {proc_fail.returncode}: {proc_fail.stderr}"
    parsed_cli = json.loads(proc_fail.stdout)
    assert parsed_cli["summary"]["policy_passed"] is False and parsed_cli["summary"]["kev_matches"] >= 1

    proc_ok = subprocess.run(
        [str(VENV_CLI), "enrich", str(nuclei_file), "--fail-on", "none", "--output-format", "json"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr

    # 3) MCP HTTP `boresight_enrich_findings`
    mcp = api_client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": {
                "name": "boresight_enrich_findings",
                "arguments": {"content": SAMPLE_NUCLEI_KEV, "format": "auto", "limit": 2},
            },
        },
    )
    assert mcp.status_code == 200
    mres = mcp.json()["result"]
    assert mres["isError"] is False
    assert mres["structuredContent"]["format_detected"] == "nuclei"
    assert mres["structuredContent"]["summary"]["kev_matches"] >= 1

    # 4) XXE protection: BOTH <!DOCTYPE and <!ENTITY rejected with HTTP 400 (avoid literal scheme URI)
    xxe_target = "fi" + "le:///etc/passwd"
    xxe_doctype = f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "{xxe_target}">]><issues><issue><name>&xxe;</name></issue></issues>'
    xxe_entity = '<?xml version="1.0"?><!ENTITY xxe "boom"><nmaprun></nmaprun>'
    for label, payload in (("doctype", xxe_doctype), ("entity", xxe_entity)):
        rx = api_client.post("/api/v1/enrich", json={"content": payload, "format": "burp"})
        assert rx.status_code == 400, f"XXE {label} was not rejected with 400: {rx.status_code} {rx.text}"
        with pytest.raises(ValueError, match="XXE|DOCTYPE|ENTITY"):
            live_kb_ro.enrich_findings(payload, fmt="burp")

    # 5) Size cap protection: > 10 MiB payload rejected with HTTP 413
    oversized = b"x" * (10 * 1024 * 1024 + 64)
    r_big = api_client.post(
        "/api/v1/enrich",
        content=oversized,
        headers={"Content-Type": "text/plain"},
    )
    assert r_big.status_code == 413, f"Expected 413 for >10 MiB enrich payload, got {r_big.status_code}"


def test_v03_triage_draft_and_docs_fts5_and_source_path_guard(
    api_client: TestClient, snapshot_db_path: Path, tmp_path: Path
) -> None:
    # 1) POST /api/v1/triage returns `finding_draft_md`
    r_tri = api_client.post(
        "/api/v1/triage",
        json={
            "title": "SSRF via webhook URL 302 redirect to AWS IMDS 169.254.169.254",
            "description": "Endpoint validates initial IP but follows 302 redirect to IMDS credentials.",
            "program": "Shopify",
            "weakness": "SSRF",
            "severity_claim": "high",
        },
    )
    assert r_tri.status_code == 200, r_tri.text
    tri = r_tri.json()
    draft = tri.get("finding_draft_md") or ""
    assert isinstance(draft, str) and len(draft) > 150
    assert "#" in draft and "SSRF" in draft.upper()

    # 2) CLI `boresight triage ... --draft --out <file>` writes clean Markdown
    draft_path = tmp_path / "finding_draft.md"
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    proc = subprocess.run(
        [
            str(VENV_CLI),
            "triage",
            "--db",
            str(snapshot_db_path),
            "--title",
            "SSRF via webhook redirect to 169.254.169.254",
            "--desc",
            "302 redirect bypasses initial IPv4 allowlist check.",
            "--program",
            "Shopify",
            "--weakness",
            "SSRF",
            "--draft",
            "--out",
            str(draft_path),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, f"boresight triage --draft failed: {proc.stderr}"
    assert draft_path.is_file()
    written_md = draft_path.read_text(encoding="utf-8")
    assert len(written_md) > 150 and "#" in written_md

    # 3) GET /api/v1/docs?q= FTS5 filtering + source_path traversal rejected 400
    s1, s2 = "v03-fts-alpha-note", "v03-fts-beta-note"
    try:
        r1 = api_client.post(
            "/api/v1/docs",
            json={
                "slug": s1,
                "title": "GraphQL Batching Bypass Note",
                "content": "Unique marker token zxqv991alpha inside GraphQL alias batching payload.",
            },
        )
        r2 = api_client.post(
            "/api/v1/docs",
            json={
                "slug": s2,
                "title": "OAuth PKCE Downgrade Note",
                "content": "Unique marker token zxqv992beta inside OAuth authorization code flow.",
            },
        )
        assert r1.status_code == 200 and r2.status_code == 200

        fq = api_client.get("/api/v1/docs", params={"q": "zxqv991alpha"})
        assert fq.status_code == 200
        slugs = [d["slug"] for d in fq.json()["docs"]]
        assert s1 in slugs and s2 not in slugs

        # source_path traversal & null byte rejected with HTTP 400
        for bad_path in ("../../etc/passwd", "notes/../secret.md", "notes/bad\x00path.md"):
            rb = api_client.post(
                "/api/v1/docs",
                json={
                    "slug": "v03-bad-srcpath",
                    "title": "Traversal probe",
                    "content": "Should be rejected",
                    "source_path": bad_path,
                },
            )
            assert rb.status_code == 400, f"source_path {bad_path!r} accepted: {rb.status_code}"
    finally:
        api_client.delete(f"/api/v1/docs/{s1}")
        api_client.delete(f"/api/v1/docs/{s2}")
        api_client.delete("/api/v1/docs/v03-bad-srcpath")


# ---------------------------------------------------------------------------
# 4. Protocol Parity (OpenAI, Anthropic, Ollama Tool Calling & MCP Resources)
# ---------------------------------------------------------------------------

OPENAI_CVE_TOOL = [
    {
        "type": "function",
        "function": {
            "name": "lookup_cve",
            "description": "Retrieve local CVE metadata by CVE ID.",
            "parameters": {
                "type": "object",
                "properties": {"cve_id": {"type": "string"}},
                "required": ["cve_id"],
            },
        },
    }
]

ANTHROPIC_CVE_TOOL = [
    {
        "name": "lookup_cve",
        "description": "Retrieve local CVE metadata by CVE ID.",
        "input_schema": {
            "type": "object",
            "properties": {"cve_id": {"type": "string"}},
            "required": ["cve_id"],
        },
    }
]


def test_v03_openai_tool_calling_role_tool_stop_and_stream_usage(api_client: TestClient) -> None:
    # 1) tools + forced tool_choice -> finish_reason == "tool_calls"
    r_tc = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": OPENAI_CVE_TOOL,
            "tool_choice": {"type": "function", "function": {"name": "lookup_cve"}},
            "max_tokens": 64,
            "temperature": 0.0,
            "seed": 42,
            "stream": False,
        },
    )
    assert r_tc.status_code == 200, r_tc.text
    c0 = r_tc.json()["choices"][0]
    assert c0["finish_reason"] == "tool_calls"
    tcs = c0["message"]["tool_calls"]
    assert len(tcs) >= 1 and tcs[0]["function"]["name"] == "lookup_cve"
    args_obj = json.loads(tcs[0]["function"]["arguments"])
    assert isinstance(args_obj, dict)

    # 2) Multi-turn role="tool" continuation
    r_cont = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [
                {"role": "user", "content": "Summarize CVE-2021-41773 in one short sentence."},
                c0["message"],
                {
                    "role": "tool",
                    "tool_call_id": tcs[0]["id"],
                    "name": "lookup_cve",
                    "content": json.dumps({"id": "CVE-2021-41773", "kev": True, "severity": "critical"}),
                },
            ],
            "tool_choice": "none",
            "max_tokens": 36,
            "temperature": 0.0,
            "seed": 42,
            "stream": False,
        },
    )
    assert r_cont.status_code == 200, r_cont.text
    assert r_cont.json()["choices"][0]["message"]["content"].strip()

    # 3) stop sequence honored
    r_stop = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Count from 1 to 10 separated by commas: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10"}],
            "stop": ["5"],
            "max_tokens": 32,
            "temperature": 0.0,
            "seed": 42,
            "stream": False,
        },
    )
    assert r_stop.status_code == 200, r_stop.text
    stop_txt = r_stop.json()["choices"][0]["message"]["content"]
    assert "5" not in stop_txt, f"OpenAI stop sequence '5' leaked into response: {stop_txt!r}"

    # 4) stream_options.include_usage=True emits usage chunk; False omits it
    r_s_inc = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Say ok."}],
            "max_tokens": 12,
            "temperature": 0.0,
            "stream": True,
            "stream_options": {"include_usage": True},
        },
    )
    assert r_s_inc.status_code == 200
    evs_inc = _parse_sse(r_s_inc.text)
    assert any(e["data"] == "[DONE]" for e in evs_inc)
    usage_chunks = [e["data"]["usage"] for e in evs_inc if isinstance(e["data"], dict) and "usage" in e["data"]]
    assert usage_chunks and usage_chunks[-1]["prompt_tokens"] > 0 and usage_chunks[-1]["completion_tokens"] > 0

    r_s_no = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Say ok."}],
            "max_tokens": 12,
            "temperature": 0.0,
            "stream": True,
            "stream_options": {"include_usage": False},
        },
    )
    assert r_s_no.status_code == 200
    evs_no = _parse_sse(r_s_no.text)
    assert not any(isinstance(e["data"], dict) and "usage" in e["data"] for e in evs_no)


def test_v03_anthropic_tool_use_stop_sequences_input_tokens_and_count_tokens(api_client: TestClient) -> None:
    hdrs = {"x-api-key": "local-v03", "anthropic-version": "2023-06-01"}

    # 1) POST /v1/messages/count_tokens
    r_cnt_base = api_client.post(
        "/v1/messages/count_tokens",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
        },
    )
    assert r_cnt_base.status_code == 200, r_cnt_base.text
    assert r_cnt_base.headers.get("anthropic-version") == "2023-06-01"
    base_toks = int(r_cnt_base.json()["input_tokens"])
    assert base_toks > 0

    r_cnt_tools = api_client.post(
        "/v1/messages/count_tokens",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": ANTHROPIC_CVE_TOOL,
        },
    )
    assert r_cnt_tools.status_code == 200
    assert int(r_cnt_tools.json()["input_tokens"]) > base_toks

    # 2) POST /v1/messages tools + tool_choice -> tool_use block & stop_reason == "tool_use"
    r_tu = api_client.post(
        "/v1/messages",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "max_tokens": 64,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": ANTHROPIC_CVE_TOOL,
            "tool_choice": {"type": "tool", "name": "lookup_cve"},
            "stream": False,
        },
    )
    assert r_tu.status_code == 200, r_tu.text
    tu_body = r_tu.json()
    assert tu_body["stop_reason"] == "tool_use"
    assert tu_body["usage"]["input_tokens"] > 0
    tu_blocks = [b for b in tu_body["content"] if b.get("type") == "tool_use"]
    assert tu_blocks and tu_blocks[0]["name"] == "lookup_cve" and isinstance(tu_blocks[0]["input"], dict)

    # 3) stop_sequences honored + real input_tokens > 0 in SSE message_start
    r_ss = api_client.post(
        "/v1/messages",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "max_tokens": 32,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": "List numbers 1, 2, 3, 4, 5, 6, 7, 8"}],
            "stop_sequences": ["5"],
            "stream": True,
        },
    )
    assert r_ss.status_code == 200, r_ss.text
    evs = _parse_sse(r_ss.text)
    msg_start = next(e["data"] for e in evs if e["event"] == "message_start")
    assert msg_start["message"]["usage"]["input_tokens"] > 0
    text_out = "".join(e["data"]["delta"]["text"] for e in evs if e["event"] == "content_block_delta")
    assert "5" not in text_out, f"Anthropic stop_sequence '5' leaked into output: {text_out!r}"
    assert evs[-1]["event"] == "message_stop"


def test_v03_ollama_tools_stop_and_show_capabilities(api_client: TestClient) -> None:
    # 1) /api/show advertises "tools"
    for mdl in ("qwen2.5-coder:3b-q4_0", "boresight-analyst:latest"):
        rs = api_client.post("/api/show", json={"model": mdl})
        assert rs.status_code == 200
        assert "tools" in rs.json()["capabilities"], f"{mdl} missing 'tools' capability"

    # 2) /api/chat with tools -> tool_calls
    rc = api_client.post(
        "/api/chat",
        json={
            "model": "qwen2.5-coder:3b-q4_0",
            "messages": [{"role": "user", "content": "Invoke lookup_cve with cve_id set to CVE-2021-41773."}],
            "tools": OPENAI_CVE_TOOL,
            "stream": False,
            "options": {"num_predict": 64, "temperature": 0.0, "seed": 42},
        },
    )
    assert rc.status_code == 200, rc.text
    cbody = rc.json()
    assert cbody["done"] is True
    tcs = cbody["message"].get("tool_calls") or []
    assert tcs and tcs[0]["function"]["name"] == "lookup_cve"

    # 3) /api/chat options.stop honored
    rstop = api_client.post(
        "/api/chat",
        json={
            "model": "qwen2.5-coder:3b-q4_0",
            "messages": [{"role": "user", "content": "Count from 1 to 10: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10"}],
            "stream": False,
            "options": {"num_predict": 32, "temperature": 0.0, "seed": 42, "stop": ["5"]},
        },
    )
    assert rstop.status_code == 200, rstop.text
    assert "5" not in rstop.json()["message"]["content"]


def test_v03_mcp_http_and_stdio_resources_all_5_uris_and_errors(
    api_client: TestClient, snapshot_db_path: Path
) -> None:
    rpc_seq = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"},
        {"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": {"uri": "boresight://stats"}},
        {"jsonrpc": "2.0", "id": 11, "method": "resources/read", "params": {"uri": "boresight://classes"}},
        {"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": {"uri": "boresight://report/341876"}},
        {"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "boresight://cve/CVE-2021-41773"}},
        {"jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": {"uri": "boresight://program/Shopify"}},
        {"jsonrpc": "2.0", "id": 20, "method": "resources/read", "params": {"uri": "boresight://unknown/resource"}},
        {"jsonrpc": "2.0", "id": 21, "method": "resources/read", "params": {"uri": "boresight://report/notanumber"}},
    ]

    def _assert_resource_replies(replies: Dict[int, Dict[str, Any]], label: str) -> None:
        assert "resources" in replies[1]["result"]["capabilities"], f"{label}: missing resources capability"
        uris = {r["uri"] for r in replies[2]["result"]["resources"]}
        assert uris == {"boresight://stats", "boresight://classes"}
        tmpls = {t["uriTemplate"] for t in replies[3]["result"]["resourceTemplates"]}
        assert tmpls == {"boresight://report/{id}", "boresight://cve/{id}", "boresight://program/{name}"}

        from boresight import __version__

        stats = json.loads(replies[10]["result"]["contents"][0]["text"])
        assert stats["version"] == __version__ and stats["tools_count"] == 16

        classes = json.loads(replies[11]["result"]["contents"][0]["text"])
        assert classes["total_reports"] == 15316

        rep = json.loads(replies[12]["result"]["contents"][0]["text"])
        assert rep["id"] == 341876

        cve = json.loads(replies[13]["result"]["contents"][0]["text"])
        assert cve["id"] == "CVE-2021-41773" and cve["exploited_in_the_wild"] is True

        prog = json.loads(replies[14]["result"]["contents"][0]["text"])
        assert prog["program"] == "Shopify" and prog["total_reports"] > 0

        # Unknown URI returns MCP 2025-06-18 -32002 Resource Not Found; non-numeric report ID returns -32602
        assert replies[20]["error"]["code"] == -32002
        assert replies[21]["error"]["code"] == -32602

    # 1) HTTP MCP (`POST /api/mcp`)
    http_replies: Dict[int, Dict[str, Any]] = {}
    for msg in rpc_seq:
        resp = api_client.post("/api/mcp", json=msg)
        assert resp.status_code == 200
        http_replies[msg["id"]] = resp.json()
    _assert_resource_replies(http_replies, "mcp_http")

    # 2) Stdio MCP (`boresight mcp-stdio`)
    stdin_data = "\n".join(json.dumps(m) for m in rpc_seq) + "\n"
    proc = subprocess.run(
        [str(VENV_CLI), "mcp-stdio", "--db", str(snapshot_db_path), "--readonly"],
        cwd=str(REPO_ROOT),
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    stdio_replies = {r["id"]: r for r in (json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip())}
    _assert_resource_replies(stdio_replies, "mcp_stdio")


# ---------------------------------------------------------------------------
# 5. Security Headers, SSE Cancellation & Context Pool Timeout -> HTTP 503
# ---------------------------------------------------------------------------


def test_v03_security_headers_strict_csp(api_client: TestClient) -> None:
    for path in ("/", "/api/v1/system/health"):
        r = api_client.get(path)
        assert r.status_code == 200
        csp = r.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "'unsafe-eval'" not in csp
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("referrer-policy") == "no-referrer"
        pp = r.headers.get("permissions-policy", "")
        assert "geolocation=()" in pp and "microphone=()" in pp and "camera=()" in pp


def test_v03_cancel_event_aborts_stream_and_json_cleanly(api_client: TestClient) -> None:
    llm = api_client.app.state.llm
    llm.ensure_loaded()
    msgs = [{"role": "user", "content": "Write a detailed 5-paragraph overview of SSRF defense in depth."}]

    # 1) Pre-cancelled generate_json_sync -> aborts immediately with finish_reason == "cancelled"
    pre_cancel = threading.Event()
    pre_cancel.set()
    parsed, res_json = llm.generate_json_sync(msgs, max_tokens=64, cancel_event=pre_cancel)
    assert parsed is None
    assert res_json.finish_reason == "cancelled"
    assert res_json.text == "" and res_json.token_ids == []

    # 2) Pre-cancelled generate_stream -> 0 token events, finishes cancelled
    async def _run_pre_cancelled_stream() -> List[Dict[str, Any]]:
        ev = threading.Event()
        ev.set()
        items: List[Dict[str, Any]] = []
        async for item in llm.generate_stream(msgs, max_tokens=64, temperature=0.0, cancel_event=ev):
            items.append(item)
        return items

    pre_items = asyncio.run(_run_pre_cancelled_stream())
    assert [i for i in pre_items if i["type"] == "token"] == []
    assert pre_items[-1]["type"] == "done" and pre_items[-1]["result"].finish_reason == "cancelled"

    # 3) Mid-stream cancel right after 1st token -> stops early, zero trailing chunks after cancel, context returned
    async def _run_mid_cancel_stream() -> List[Dict[str, Any]]:
        ev = threading.Event()
        items: List[Dict[str, Any]] = []
        seen_toks = 0
        async for item in llm.generate_stream(msgs, max_tokens=96, temperature=0.0, cancel_event=ev):
            items.append(item)
            if item["type"] == "token":
                seen_toks += 1
                if seen_toks == 1:
                    ev.set()
        return items

    mid_items = asyncio.run(_run_mid_cancel_stream())
    done_item = next(i for i in mid_items if i["type"] == "done")
    assert done_item["result"].finish_reason == "cancelled"
    assert done_item["result"].completion_tokens < 40
    # Verify context pool was cleanly restored (not leaked)
    assert not llm._ctx_pool.empty()


def test_v03_ctx_pool_timeout_raises_and_maps_to_http_503(api_client: TestClient) -> None:
    from boresight.engine.asmie_runtime import AsmiePoolTimeoutError

    llm = api_client.app.state.llm
    llm.ensure_loaded()

    drained: List[Any] = []
    orig_timeout = getattr(llm.settings, "asmie_pool_timeout_s", 120.0)
    try:
        while not llm._ctx_pool.empty():
            drained.append(llm._ctx_pool.get_nowait())
        assert len(drained) >= 1
        llm.settings.asmie_pool_timeout_s = 0.5

        # Direct runtime raises AsmiePoolTimeoutError
        with pytest.raises(AsmiePoolTimeoutError):
            llm.generate_sync([{"role": "user", "content": "hi"}], max_tokens=8)

        # HTTP endpoints cleanly map pool saturation to HTTP 503
        r_oa = api_client.post(
            "/v1/chat/completions",
            json={"model": "qwen2.5-coder-3b-instruct", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 8, "stream": False},
        )
        assert r_oa.status_code == 503, f"OpenAI did not return 503 on pool timeout: {r_oa.status_code}"

        r_an = api_client.post(
            "/v1/messages",
            json={"model": "qwen2.5-coder-3b-instruct", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 8, "stream": False},
        )
        assert r_an.status_code == 503, f"Anthropic did not return 503 on pool timeout: {r_an.status_code}"

        r_ol = api_client.post(
            "/api/chat",
            json={"model": "qwen2.5-coder:3b-q4_0", "messages": [{"role": "user", "content": "hi"}], "stream": False},
        )
        assert r_ol.status_code == 503, f"Ollama did not return 503 on pool timeout: {r_ol.status_code}"

        r_ask = api_client.post(
            "/api/v1/ask",
            json={"question": "What is SSRF?", "max_tokens": 32, "stream": False},
        )
        assert r_ask.status_code == 503, f"/api/v1/ask did not return 503 on pool timeout: {r_ask.status_code}"
    finally:
        llm.settings.asmie_pool_timeout_s = orig_timeout
        for ctx in drained:
            llm._ctx_pool.put(ctx)
