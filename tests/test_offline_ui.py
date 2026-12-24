"""100% Offline Frontend Audit, WCAG 2.1 AA, Degraded Modes & E2E Headless Browser Verification."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

import httpx
import numpy as np
import pytest

from conftest import FRONTEND_DIST, REPO_ROOT

EXTERNAL_CDN_RE = re.compile(
    r"https?://(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com|fastapi\.tiangolo\.com)",
    re.I,
)

AXE_CORE_CANDIDATES = (
    REPO_ROOT / "frontend" / "node_modules" / "axe-core" / "axe.min.js",
    REPO_ROOT / "frontend" / "node_modules" / "axe-core" / "axe.js",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _require_playwright_and_dist():
    """Skip synthetic browser tests cleanly in backend-only CI without playwright or built SPA."""
    if not (FRONTEND_DIST / "index.html").exists():
        pytest.skip("frontend/dist/index.html not built (run `make frontend` first)")
    return pytest.importorskip("playwright.sync_api")


def _launch_chromium(pw: Any):
    chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
    return pw.chromium.launch(headless=True, executable_path=chrome_bin)


def _qvec(seed: int, dim: int = 384) -> Tuple[bytes, float, float]:
    rng = np.random.default_rng(seed)
    v = rng.standard_normal(dim).astype(np.float32)
    v /= max(float(np.linalg.norm(v)), 1e-12)
    scale = max(float(np.max(np.abs(v))) / 127.0, 1e-12)
    q = np.clip(np.rint(v / scale), -127, 127).astype("<i1")
    return q.tobytes(), float(scale), float(np.linalg.norm(q.astype(np.float32)))


def _build_synthetic_db(db_path: Path) -> Path:
    """Create a rich, self-contained synthetic SQLite corpus DB for fast offline Playwright E2E QA."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)

        reports = [
            (
                999001,
                "SSRF via webhook avatar redirect reaches AWS IMDS 169.254.169.254",
                "shopify",
                "Shopify",
                "high",
                "resolved",
                5000.0,
                140,
                "Server-Side Request Forgery (SSRF)",
                "CWE-918",
                8.2,
                "## Reproduction\nSend a 302 redirect to http://169.254.169.254/latest/meta-data/iam/security-credentials/.\n\n```http\nGET /api/v2/webhooks/test HTTP/1.1\nHost: shop.example\n```\n",
                "Webhook URL allowlist bypassed via HTTP 302 redirect to link-local metadata.",
                "2026-01-15T00:00:00Z",
            ),
            (
                999002,
                "OAuth redirect_uri parser differential leaks authorization code",
                "acmecorp",
                "AcmeCorp",
                "medium",
                "resolved",
                1500.0,
                72,
                "Open Redirect",
                "CWE-601",
                6.1,
                "## Reproduction\nSupply https://acmecorp.com.evil.test in redirect_uri parameter.",
                "Prefix match allows attacker domain suffix to capture OAuth code.",
                "2026-01-16T00:00:00Z",
            ),
            (
                999003,
                "Stored XSS and Tracking Pixel Neutralization Probe",
                "shopify",
                "Shopify",
                "high",
                "resolved",
                3500.0,
                95,
                "Cross-site Scripting (XSS) - Stored",
                "CWE-79",
                7.4,
                (
                    "## PoC\n\n"
                    "<script>window.__bs_xss_body=1</script>\n\n"
                    '<img src="https://evil.invalid/raw-html-pixel.png" onerror="window.__bs_xss_img=1" />\n\n'
                    "![tracker](https://evil.invalid/md-pixel.png)\n\n"
                    "[bad link](javascript:window.__bs_xss_js=1)\n\n"
                    "[safe link](https://hackerone.com/reports/999001)\n\n"
                    "```http\n"
                    "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\n"
                    "Host: 169.254.169.254\n"
                    "```\n"
                ),
                "Summary with <script>window.__bs_xss_sum=1</script> and ![px](https://evil.invalid/summary-pixel.png)",
                "2026-01-17T00:00:00Z",
            ),
            (
                999004,
                "IDOR in GraphQL organization mutation exposes billing invoices",
                "gitlab",
                "GitLab",
                "critical",
                "resolved",
                12000.0,
                210,
                "Improper Access Control - Generic",
                "CWE-284",
                9.1,
                "## Reproduction\nSwap organizationId global ID in GraphQL query to download tenant invoices.",
                "Missing tenant authorization check on GraphQL billing node.",
                "2026-01-18T00:00:00Z",
            ),
            (
                999005,
                "SQL injection in reporting filter parameter via JSON operator",
                "acmecorp",
                "AcmeCorp",
                "critical",
                "resolved",
                8500.0,
                160,
                "SQL Injection",
                "CWE-89",
                9.8,
                "## Reproduction\nInject JSON key payload into sort_field query parameter to extract credentials.",
                "Unparameterized ORDER BY clause enables stacked SQL execution.",
                "2026-01-19T00:00:00Z",
            ),
            (
                999006,
                "Race condition in gift card redemption allows double spend",
                "shopify",
                "Shopify",
                "high",
                "resolved",
                4000.0,
                88,
                "Race Condition",
                "CWE-362",
                7.5,
                "## Reproduction\nSend 10 concurrent HTTP/2 POST requests to /checkout/redeem.",
                "Non-atomic balance deduction permits parallel gift card reuse.",
                "2026-01-20T00:00:00Z",
            ),
            (
                999007,
                "Verbose server header leaks build version",
                "shopify",
                "Shopify",
                "low",
                "informative",
                0.0,
                5,
                "Information Disclosure",
                "CWE-200",
                3.1,
                "## Details\nServer header exposes minor release string.",
                "Closed as informative due to negligible security impact.",
                "2026-01-21T00:00:00Z",
            ),
            (
                999008,
                "Duplicate SSRF in webhook preview endpoint",
                "shopify",
                "Shopify",
                "high",
                "duplicate",
                0.0,
                8,
                "Server-Side Request Forgery (SSRF)",
                "CWE-918",
                8.2,
                "## Details\nDuplicate of #999001 via HTTP 302 redirect.",
                "Closed as duplicate of #999001.",
                "2026-01-22T00:00:00Z",
            ),
        ]
        for row in reports:
            conn.execute(
                """
                INSERT INTO reports(
                    id, title, program, program_name, severity, substate, bounty, votes,
                    weakness, cwe_id, cvss_score, body, summary, disclosed_at, detail_at, detail_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), 200)
                """,
                row,
            )

        # Cross-report chain/bypass references so Attack Chains lens has chords & fix-regression edges
        conn.execute(
            "INSERT INTO report_refs(report_id, ref_id) VALUES (?, ?)",
            (999008, 999001),
        )
        conn.execute(
            "INSERT INTO report_refs(report_id, ref_id) VALUES (?, ?)",
            (999003, 999001),
        )

        # Sections
        for rid, heading, text in (
            (999001, "Reproduction", "Redirect bypass hits AWS IMDSv1 endpoint at 169.254.169.254."),
            (999002, "Impact", "OAuth redirect_uri bypass steals authorization code."),
            (999004, "PoC", "GraphQL IDOR enumerates arbitrary organization invoices."),
            (999005, "SQLi PoC", "Order-by injection leaks database password hashes."),
        ):
            conn.execute(
                "INSERT INTO sections(report_id, seq, origin, heading, text) VALUES (?, 0, 'body', ?, ?)",
                (rid, heading, text),
            )

        # Techniques across lateral sources
        techniques = [
            (
                "MITRE-ATTACK",
                "ATT&CK / Initial Access",
                "ssrf",
                "attack/T1552.005.md",
                "T1552.005 Cloud Instance Metadata API credential retrieval via SSRF.",
                "https://attack.mitre.org/techniques/T1552/005/",
            ),
            (
                "OWASP-CheatSheets",
                "SSRF Prevention",
                "ssrf",
                "cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md",
                "Pin resolved IP addresses, deny 169.254.0.0/16, and disable automatic HTTP redirects.",
                "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
            ),
            (
                "SigmaHQ",
                "Cloud IMDS Access Detection",
                "ssrf",
                "rules/cloud/aws_imds_ssrf.yml",
                "Detect web worker processes connecting to 169.254.169.254 metadata service.",
                "https://github.com/SigmaHQ/sigma",
            ),
            (
                "MITRE-CWE",
                "CWE-918 SSRF",
                "ssrf",
                "cwe/CWE-918.md",
                "CWE-918 Server-Side Request Forgery allows server requests to unintended internal endpoints.",
                "https://cwe.mitre.org/data/definitions/918.html",
            ),
            (
                "MITRE-CAPEC",
                "CAPEC-664 SSRF",
                "ssrf",
                "capec/CAPEC-664.md",
                "CAPEC-664 Server Side Request Forgery attack pattern targeting internal metadata.",
                "https://capec.mitre.org/data/definitions/664.html",
            ),
            (
                "PayloadsAllTheThings",
                "Server Side Request Forgery",
                "ssrf",
                "SSRF/README.md",
                "Bypass IPv4 filters with 302 redirects, IPv6 mapped addresses, and decimal notation.",
                "https://github.com/swisskyrepo/PayloadsAllTheThings",
            ),
        ]
        for idx, t in enumerate(techniques, start=1):
            conn.execute(
                """
                INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (*t, f"{t[0]}:{t[1]}:{t[3]}:{idx}"),
            )

        # CVEs (KEV + Nuclei ready + non-KEV)
        cves = [
            (
                "CVE-2024-3400",
                "PAN-OS GlobalProtect Arbitrary File Creation & Command Injection",
                "critical",
                "Command injection in Palo Alto Networks PAN-OS GlobalProtect gateway.",
                "pan-os",
                1,
                0.97,
                10.0,
                "id: CVE-2024-3400\ninfo:\n  name: PAN-OS GlobalProtect RCE\n  severity: critical\n",
            ),
            (
                "CVE-2021-41773",
                "Apache HTTP Server 2.4.49 Path Traversal and File Disclosure",
                "high",
                "Path normalization flaw in Apache HTTP Server 2.4.49 allows reading arbitrary files.",
                "apache_http_server",
                1,
                0.94,
                7.5,
                "id: CVE-2021-41773\ninfo:\n  name: Apache 2.4.49 Path Traversal\n  severity: high\n",
            ),
            (
                "CVE-2023-22515",
                "Atlassian Confluence Broken Access Control Privilege Escalation",
                "critical",
                "Unauthenticated privilege escalation in Atlassian Confluence Data Center and Server.",
                "confluence",
                1,
                0.95,
                9.8,
                "id: CVE-2023-22515\ninfo:\n  name: Confluence Privilege Escalation\n  severity: critical\n",
            ),
            (
                "CVE-2025-11111",
                "Acme Widget Medium Exposure",
                "medium",
                "Information exposure in Acme Widget admin diagnostic panel.",
                "acme_widget",
                0,
                0.15,
                5.3,
                None,
            ),
        ]
        for idx_c, (cid, name, sev, desc, prod, kev, epss, cvss, tpl) in enumerate(cves, start=1):
            conn.execute(
                """
                INSERT INTO cves(id, name, severity, description, product, kev, epss, cvss, template)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cid, name, sev, desc, prod, kev, epss, cvss, tpl),
            )
            year = int(cid.split("-")[1])
            band = 2 if kev else (1 if tpl else 0)
            conn.execute(
                "INSERT INTO cve_map(id, year, band, pos, epss, month) VALUES (?, ?, ?, ?, ?, 4)",
                (cid, year, band, idx_c, epss),
            )

        # Seeded private note so /browse shows `Custom Notes (1)` on initial page load
        conn.execute(
            """
            INSERT INTO custom_docs(slug, title, content, program, vuln_class, severity, tags, content_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "seed-note-01",
                "Initial Seeded Research Note",
                "## Observation\nVerified 302 redirect bypass against webhook allowlist.",
                "Shopify",
                "SSRF",
                "high",
                json.dumps(["ssrf", "seed"]),
                "a" * 64,
            ),
        )

        # Deterministic 384d Int8 embeddings across all 5 vector tables
        conn.execute(
            """
            INSERT INTO embedding_meta(model_id, backend, dim, dtype, pooling, normalize, is_default)
            VALUES ('all-MiniLM-L6-v2-int8', 'onnxruntime', 384, 'int8', 'mean', 1, 1)
            """
        )
        for idx, row in enumerate(reports, start=1):
            blob, sc, nrm = _qvec(1000 + idx)
            conn.execute(
                """
                INSERT INTO report_embeddings(report_id, model_id, dim, dtype, vector, scale, norm, content_hash)
                VALUES (?, 'all-MiniLM-L6-v2-int8', 384, 'int8', ?, ?, ?, ?)
                """,
                (row[0], blob, sc, nrm, f"syn-rep-{row[0]}"),
            )
        for idx, (sid, rid) in enumerate(
            conn.execute("SELECT id, report_id FROM sections ORDER BY id").fetchall(), start=1
        ):
            blob, sc, nrm = _qvec(2000 + idx)
            conn.execute(
                """
                INSERT INTO section_embeddings(section_id, report_id, model_id, dim, dtype, vector, scale, norm, content_hash)
                VALUES (?, ?, 'all-MiniLM-L6-v2-int8', 384, 'int8', ?, ?, ?, ?)
                """,
                (sid, rid, blob, sc, nrm, f"syn-sec-{sid}"),
            )
        for idx, (tid,) in enumerate(conn.execute("SELECT id FROM techniques ORDER BY id").fetchall(), start=1):
            blob, sc, nrm = _qvec(3000 + idx)
            conn.execute(
                """
                INSERT INTO technique_embeddings(technique_id, model_id, dim, dtype, vector, scale, norm, content_hash)
                VALUES (?, 'all-MiniLM-L6-v2-int8', 384, 'int8', ?, ?, ?, ?)
                """,
                (tid, blob, sc, nrm, f"syn-tech-{tid}"),
            )
        for idx, cve_row in enumerate(cves, start=1):
            blob, sc, nrm = _qvec(4000 + idx)
            conn.execute(
                """
                INSERT INTO cve_embeddings(cve_id, model_id, dim, dtype, vector, scale, norm, content_hash)
                VALUES (?, 'all-MiniLM-L6-v2-int8', 384, 'int8', ?, ?, ?, ?)
                """,
                (cve_row[0], blob, sc, nrm, f"syn-cve-{cve_row[0]}"),
            )
        for idx, (did,) in enumerate(conn.execute("SELECT id FROM custom_docs ORDER BY id").fetchall(), start=1):
            blob, sc, nrm = _qvec(5000 + idx)
            conn.execute(
                """
                INSERT INTO custom_doc_embeddings(doc_id, model_id, dim, dtype, vector, scale, norm, content_hash)
                VALUES (?, 'all-MiniLM-L6-v2-int8', 384, 'int8', ?, ?, ?, ?)
                """,
                (did, blob, sc, nrm, f"syn-doc-{did}"),
            )

        conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('data_at', '2026-01-22T00:00:00Z')")
        conn.commit()
    finally:
        conn.close()
    return db_path


@contextlib.contextmanager
def _run_boresight_server(
    db_path: Path,
    work_dir: Path,
    *,
    readonly: bool = False,
    api_token: Optional[str] = None,
    disable_llm: bool = False,
    state_db_path: Optional[Path] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> Iterator[str]:
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    env = dict(os.environ)
    # Strip any ambient auth or rate-limit overrides so each test controls its exact mode
    for k in (
        "BORESIGHT_API_TOKEN",
        "BORESIGHT_API_TOKENS",
        "BORESIGHT_READONLY",
        "BORESIGHT_RATE_LIMIT_RPM",
        "BORESIGHT_STATE_DB",
    ):
        env.pop(k, None)

    env.update(
        {
            "BORESIGHT_DB": str(db_path),
            "BORESIGHT_OFFLINE": "1",
            "BORESIGHT_DATA_DIR": str(work_dir),
            "BORESIGHT_RECEIPT_KEY": str(work_dir / ".receipt_key"),
            "BORESIGHT_ASPX_CACHE_DIR": str(work_dir / ".aspx_cache"),
            "BORESIGHT_ASPX_DISK_CACHE": "0",
        }
    )
    # Reuse repo models dir by default unless LLM is explicitly disabled for embedder-only testing
    if "BORESIGHT_MODELS_DIR" not in env:
        env["BORESIGHT_MODELS_DIR"] = str(REPO_ROOT / "data" / "models")
    if disable_llm:
        env["BORESIGHT_LLM_PATH"] = str(work_dir / "nonexistent-embedder-only.gguf")
    if api_token:
        env["BORESIGHT_API_TOKEN"] = api_token
    if state_db_path is not None:
        env["BORESIGHT_STATE_DB"] = str(state_db_path)
    if extra_env:
        env.update(extra_env)

    cmd = [
        sys.executable,
        "-m",
        "boresight.cli",
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--db",
        str(db_path),
    ]
    if readonly:
        cmd.append("--readonly")
    if state_db_path is not None:
        cmd.extend(["--state-db", str(state_db_path)])

    proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 30.0
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=5)
                raise RuntimeError(f"boresight serve exited early ({proc.returncode}):\n{out}\n{err}")
            try:
                r = httpx.get(f"{url}/healthz", timeout=2.0)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        assert ready, f"boresight serve did not become healthy at {url}/healthz within 30s"
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()


def _attach_strict_monitors(
    page: Any,
    base_url: str,
    *,
    allow_api_statuses: Sequence[int] = (),
) -> Dict[str, List[str]]:
    """Attach zero-egress, zero-console-error, zero-page-error, and zero-CSP-violation monitors."""
    log: Dict[str, List[str]] = {
        "external": [],
        "console": [],
        "page": [],
        "api": [],
        "csp": [],
    }
    page.add_init_script(
        """() => {
            window.__bs_csp_violations = [];
            window.addEventListener('securitypolicyviolation', (ev) => {
                window.__bs_csp_violations.push(
                    `${ev.violatedDirective} :: ${ev.blockedURI || 'inline'}`
                );
            });
        }"""
    )

    def _on_req(req) -> None:
        u = req.url
        if u.startswith(("data:", "blob:", "about:")):
            return
        if not u.startswith(base_url):
            log["external"].append(f"{req.method} {u}")

    def _on_resp(resp) -> None:
        if resp.url.startswith(base_url) and "/api/" in resp.url and resp.status >= 400:
            if resp.status not in allow_api_statuses:
                log["api"].append(f"{resp.status} {resp.url}")

    page.on("request", _on_req)
    page.on("response", _on_resp)
    page.on("console", lambda msg: log["console"].append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: log["page"].append(str(err)))
    return log


def _collect_csp_violations(page: Any, log: Dict[str, List[str]]) -> None:
    try:
        viols = page.evaluate("() => window.__bs_csp_violations || []")
        if viols:
            log["csp"].extend(str(v) for v in viols)
    except Exception:
        pass


def _assert_clean_monitors(
    log: Dict[str, List[str]],
    *,
    allow_console_substrings: Sequence[str] = (),
) -> None:
    console_errs = [
        c for c in log["console"] if not any(sub in c for sub in allow_console_substrings)
    ]
    assert log["external"] == [], f"OFFLINE VIOLATION - external requests fired: {log['external']}"
    assert log["csp"] == [], f"CSP violations detected: {log['csp']}"
    assert console_errs == [], f"Console errors observed: {console_errs}"
    assert log["page"] == [], f"Uncaught page errors observed: {log['page']}"
    assert log["api"] == [], f"Failed API calls (>=400): {log['api']}"


def _assert_strict_security_headers(resp: Any, label: str) -> None:
    assert resp is not None and resp.status == 200, (
        f"Expected 200 OK on {label}, got {resp.status if resp else None}"
    )
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    csp = hdrs.get("content-security-policy", "")
    assert "default-src 'self'" in csp, f"Missing default-src 'self' CSP on {label}: {csp!r}"
    assert "script-src 'self'" in csp, f"Missing script-src 'self' CSP on {label}: {csp!r}"
    assert "connect-src 'self'" in csp, f"Missing connect-src 'self' CSP on {label}: {csp!r}"
    assert "frame-ancestors 'none'" in csp, f"Missing frame-ancestors 'none' CSP on {label}: {csp!r}"
    assert "'unsafe-eval'" not in csp, f"Unsafe eval in CSP on {label}: {csp!r}"
    assert hdrs.get("x-frame-options") == "DENY", f"Missing X-Frame-Options: DENY on {label}"
    assert hdrs.get("x-content-type-options") == "nosniff", f"Missing nosniff on {label}"
    assert hdrs.get("referrer-policy") == "no-referrer", f"Missing Referrer-Policy on {label}"


def _parse_rgb_color(color_str: str) -> Optional[Tuple[int, int, int, float]]:
    m = re.match(
        r"rgba?\(\s*([0-9.]+)\s*,\s*([0-9.]+)\s*,\s*([0-9.]+)(?:\s*,\s*([0-9.]+))?\s*\)",
        (color_str or "").strip(),
    )
    if m:
        return (
            int(round(float(m.group(1)))),
            int(round(float(m.group(2)))),
            int(round(float(m.group(3)))),
            float(m.group(4)) if m.group(4) is not None else 1.0,
        )
    s = (color_str or "").strip().lstrip("#")
    if len(s) == 6 and re.fullmatch(r"[0-9a-fA-F]{6}", s):
        return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16), 1.0)
    if len(s) == 3 and re.fullmatch(r"[0-9a-fA-F]{3}", s):
        return (int(s[0] * 2, 16), int(s[1] * 2, 16), int(s[2] * 2, 16), 1.0)
    return None


def _contrast_ratio(fg_str: str, bg_str: str) -> float:
    fg = _parse_rgb_color(fg_str)
    bg = _parse_rgb_color(bg_str)
    assert fg is not None and bg is not None, f"Could not parse colors: fg={fg_str!r}, bg={bg_str!r}"

    def _rel_lum(rgb: Tuple[int, int, int]) -> float:
        vals: List[float] = []
        for ch in rgb:
            c = ch / 255.0
            vals.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
        return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]

    l1 = _rel_lum(fg[:3])
    l2 = _rel_lum(bg[:3])
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _find_vendored_axe() -> Optional[Path]:
    for cand in AXE_CORE_CANDIDATES:
        if cand.is_file():
            return cand
    return None


# ===========================================================================
# 1. SYNTHETIC FAST OFFLINE UI & ACCESSIBILITY TESTS (CI + Local)
# ===========================================================================


@pytest.mark.synthetic
def test_frontend_dist_zero_external_fonts_or_cdns() -> None:
    if not (FRONTEND_DIST / "index.html").exists():
        pytest.skip("frontend/dist/index.html not built (run `make frontend`)")
    fonts_dir = FRONTEND_DIST / "fonts"
    assert fonts_dir.exists() and list(fonts_dir.glob("*.woff2")), (
        "Self-hosted WOFF2 fonts missing in frontend/dist/fonts/"
    )

    for f in FRONTEND_DIST.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".html", ".js", ".css", ".svg", ".json"):
            txt = f.read_text(encoding="utf-8", errors="ignore")
            m = EXTERNAL_CDN_RE.search(txt)
            assert m is None, f"External CDN/font URL found in {f}: {m.group(0)}"


@pytest.fixture(scope="module")
def synthetic_server_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    _require_playwright_and_dist()
    work_dir = tmp_path_factory.mktemp("boresight_syn_ui")
    db_path = _build_synthetic_db(work_dir / "boresight.db")
    with _run_boresight_server(db_path, work_dir, disable_llm=True) as url:
        yield url


@pytest.mark.synthetic
def test_synthetic_offline_api_docs_zero_cdn_and_strict_csp(synthetic_server_url: str) -> None:
    """Verify /api/docs loads 100% offline in Chromium with 200 OK, strict CSP, zero CDN, readable explorer."""
    pw_mod = _require_playwright_and_dist()

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, synthetic_server_url)

        resp = page.goto(f"{synthetic_server_url}/api/docs", wait_until="networkidle", timeout=30_000)
        _assert_strict_security_headers(resp, "/api/docs")
        html_raw = resp.text()
        assert EXTERNAL_CDN_RE.search(html_raw) is None, "External CDN leak detected in /api/docs HTML"

        body_txt = page.inner_text("body")
        for expected in (
            "100% OFFLINE",
            "ZERO CDN",
            "Offline API Reference",
            "Full OpenAPI 3.1 JSON",
            "/api/v1/enrich",
            "/api/v1/triage",
            "/api/mcp",
            "/healthz",
            "/readyz",
        ):
            assert expected in body_txt, f"Expected '{expected}' in /api/docs body"
        assert page.locator("a[href='/api/openapi.json']").count() == 1

        # Verify OpenAPI 3.1 JSON linked from /api/docs resolves cleanly offline
        oa_resp = page.request.get(f"{synthetic_server_url}/api/openapi.json")
        assert oa_resp.status == 200
        oa_json = oa_resp.json()
        assert str(oa_json.get("openapi", "")).startswith("3.")
        assert "/api/v1/enrich" in oa_json.get("paths", {})

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_five_lenses_url_deeplinks_back_forward_and_table_views(
    synthetic_server_url: str,
) -> None:
    """Verify all 5 Command Deck lenses, filter URL sync, browser Back/Forward, Table Views, and XSS safety."""
    pw_mod = _require_playwright_and_dist()

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, synthetic_server_url)

        # Lens 1: Semantic Map + filter URL sync + accessible Table View
        resp = page.goto(f"{synthetic_server_url}/", wait_until="networkidle", timeout=30_000)
        _assert_strict_security_headers(resp, "/")
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)

        page.get_by_role("button", name="Severity").click()
        page.get_by_role("button", name="Density").click()
        page.wait_for_timeout(200)
        assert "lens=semantic" in page.url and "color=severity" in page.url and "density=1" in page.url

        # Toggle accessible Table View on Lens 1 and inspect a row
        table_btn = page.get_by_role("button", name="Table", exact=True)
        table_btn.click()
        assert table_btn.get_attribute("aria-pressed") == "true"
        sem_region = page.locator("div[role='region'][aria-label='Semantic Atlas Accessible Data Table']")
        sem_region.wait_for(state="visible", timeout=10_000)
        first_row_btn = sem_region.locator("tbody button").first
        first_row_btn.wait_for(state="visible", timeout=10_000)
        first_row_btn.click()
        page.locator("aside[aria-label='Live Intelligence Rail']").wait_for(state="visible", timeout=10_000)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # Lens 2: Optical Polar + metric URL sync
        page.locator("nav[aria-label='Command Deck Lenses'] button").nth(1).click()
        page.locator("svg[aria-label*='Optical Polar']").wait_for(state="visible", timeout=15_000)
        page.wait_for_timeout(200)
        assert "lens=polar" in page.url
        page.get_by_role("button", name="Total Bounty $").click()
        page.wait_for_timeout(150)
        assert "metric=bounty" in page.url

        # Lens 3: Attack Chains + accessible Table View
        page.locator("nav[aria-label='Command Deck Lenses'] button").nth(2).click()
        page.locator("canvas[aria-label*='Attack Chains']").wait_for(state="visible", timeout=15_000)
        page.wait_for_timeout(200)
        assert "lens=chains" in page.url
        page.get_by_role("button", name="Table", exact=True).click()
        page.locator("div[role='region'][aria-label='Attack Chains Accessible Table']").wait_for(
            state="visible", timeout=10_000
        )

        # Lens 4: Programs + search filter URL sync + tile selection
        page.locator("nav[aria-label='Command Deck Lenses'] button").nth(3).click()
        page.wait_for_selector("[aria-label='Program Attack-Surface Squarified Treemap']", timeout=15_000)
        page.wait_for_timeout(200)
        assert "lens=programs" in page.url
        prog_filter = page.locator("input[aria-label='Filter programs']")
        prog_filter.fill("Shopify")
        page.wait_for_timeout(200)
        assert "q=Shopify" in page.url
        page.locator("[aria-label='Program Attack-Surface Squarified Treemap'] button", has_text="Shopify").first.click()
        page.locator("aside[aria-label='Live Intelligence Rail']").wait_for(state="visible", timeout=10_000)
        prog_filter.fill("")
        prog_filter.blur()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # Lens 5: CVE Risk + KEV filter URL sync + accessible Table View -> CVE Rail
        page.locator("nav[aria-label='Command Deck Lenses'] button").nth(4).click()
        page.locator("canvas[aria-label*='CVE Publication Year']").wait_for(state="visible", timeout=15_000)
        page.wait_for_timeout(200)
        assert "lens=cves" in page.url
        kev_btn = page.get_by_role("button", name="KEV Only")
        kev_btn.click()
        assert kev_btn.get_attribute("aria-pressed") == "true"
        page.wait_for_timeout(150)
        assert "kev=1" in page.url

        page.get_by_role("button", name="Table", exact=True).click()
        cve_table = page.locator("div[role='region'][aria-label='CVE Risk Matrix Accessible Table']")
        cve_table.wait_for(state="visible", timeout=10_000)
        cve_btn = cve_table.get_by_role("button", name="CVE-2024-3400")
        cve_btn.wait_for(state="visible", timeout=10_000)
        cve_btn.click()
        rail = page.locator("aside[aria-label='Live Intelligence Rail']")
        rail.wait_for(state="visible", timeout=10_000)
        assert "CVE-2024-3400" in rail.inner_text()
        assert "cve=CVE-2024-3400" in page.url

        # Browser Back & Forward navigation syncs lens & URL cleanly
        page.go_back(wait_until="networkidle")
        page.wait_for_timeout(250)
        url_after_back = page.url
        assert "cve=CVE-2024-3400" not in url_after_back
        page.go_back(wait_until="networkidle")
        page.wait_for_timeout(250)
        assert "lens=programs" in page.url or "lens=chains" in page.url or "lens=cves" in page.url
        page.go_forward(wait_until="networkidle")
        page.wait_for_timeout(250)
        assert page.url == url_after_back
        assert page.locator("nav[aria-label='Command Deck Lenses'] button").nth(4).get_attribute("aria-pressed") == "true"

        # XSS & tracking-pixel neutralization probe on synthetic report #999003
        r_rep = page.goto(f"{synthetic_server_url}/report/999003", wait_until="networkidle", timeout=30_000)
        _assert_strict_security_headers(r_rep, "/report/999003")
        page.wait_for_timeout(300)
        xss_flags = page.evaluate(
            "() => ({sum: window.__bs_xss_sum, body: window.__bs_xss_body, img: window.__bs_xss_img, js: window.__bs_xss_js})"
        )
        assert all(v is None for v in xss_flags.values()), f"XSS executed: {xss_flags}"
        assert page.locator("img[src*='evil.invalid']").count() == 0
        assert page.locator("a[href^='javascript:']").count() == 0
        assert page.locator("a[href='https://evil.invalid/md-pixel.png'][rel*='noopener']").count() >= 1
        assert page.locator("button[aria-label='Copy code block']").first.is_visible()

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_wcag_aa_dark_light_contrast_focus_trap_inert_polar_and_aria_sort(
    synthetic_server_url: str,
) -> None:
    """Automated WCAG 2.1 AA checks across Dark Obsidian & Light Archival Vellum themes:
    - Computed token & text contrast ratios >= 4.5:1 + <meta name="color-scheme"> sync
    - Global Cmd/Ctrl+K opens FindModal, Tab focus trap stays inside, Escape restores focus
    - AnalystDrawer has inert when closed and removes inert when open
    - OpticalPolarLens SVG role="group", tabIndex=0, Enter keyboard activation
    - EnrichPage sortable column aria-sort transitions
    - Optional offline vendored axe-core WCAG 2.1 AA scan (0 critical/serious violations)
    """
    pw_mod = _require_playwright_and_dist()
    axe_path = _find_vendored_axe()

    def _audit_theme_tokens_and_meta(page: Any, expected_theme: str, route: str) -> None:
        info = page.evaluate(
            """() => {
                const cs = getComputedStyle(document.documentElement);
                const bodyCs = getComputedStyle(document.body);
                const metaScheme = document.querySelector('meta[name="color-scheme"]')?.getAttribute('content') || '';
                const metaTheme = document.querySelector('meta[name="theme-color"]')?.getAttribute('content') || '';
                const tok = (name) => cs.getPropertyValue(name).trim();
                return {
                    datasetTheme: document.documentElement.dataset.theme || '',
                    metaScheme,
                    metaTheme,
                    bodyColor: bodyCs.color,
                    bodyBg: bodyCs.backgroundColor,
                    tokens: {
                        bg: tok('--bg'),
                        panel: tok('--panel'),
                        raise: tok('--raise'),
                        ink: tok('--ink'),
                        dim: tok('--dim'),
                        signal: tok('--signal'),
                        signalInk: tok('--signal-ink'),
                        kev: tok('--kev'),
                        amber: tok('--amber'),
                        local: tok('--local'),
                        localInk: tok('--local-ink'),
                    },
                };
            }"""
        )
        assert info["datasetTheme"] == expected_theme, f"Theme mismatch on {route}: {info}"
        assert info["metaScheme"] == expected_theme, f"<meta name=color-scheme> mismatch on {route}: {info}"
        assert info["metaTheme"] == ("#f6f4ed" if expected_theme == "light" else "#11110e")

        t = info["tokens"]
        # Body computed text contrast
        assert _contrast_ratio(info["bodyColor"], info["bodyBg"]) >= 4.5, (
            f"Body contrast < 4.5:1 on {route} ({expected_theme}): {info['bodyColor']} vs {info['bodyBg']}"
        )
        # All semantic text tokens vs all three elevation surfaces (--bg, --panel, --raise)
        for surface_name in ("bg", "panel", "raise"):
            surf = t[surface_name]
            for fg_name in ("ink", "dim", "signal", "kev", "amber", "local"):
                ratio = _contrast_ratio(t[fg_name], surf)
                assert ratio >= 4.5, (
                    f"WCAG AA contrast failure on {route} ({expected_theme}): "
                    f"--{fg_name} ({t[fg_name]}) on --{surface_name} ({surf}) = {ratio:.2f}:1 < 4.5:1"
                )
        # Primary CTA button contrast (--signal-ink on --signal, --local-ink on --local)
        assert _contrast_ratio(t["signalInk"], t["signal"]) >= 4.5, (
            f"CTA --signal-ink on --signal failed WCAG AA ({expected_theme})"
        )
        assert _contrast_ratio(t["localInk"], t["local"]) >= 4.5, (
            f"CTA --local-ink on --local failed WCAG AA ({expected_theme})"
        )

    def _run_vendored_axe_if_present(page: Any, label: str) -> None:
        if axe_path is None:
            return
        page.add_script_tag(path=str(axe_path))
        res = page.evaluate(
            """async () => {
                return await window.axe.run(document, {
                    runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] }
                });
            }"""
        )
        bad = [v for v in res.get("violations", []) if v.get("impact") in ("critical", "serious")]
        assert not bad, f"axe-core WCAG 2.1 AA violations on {label}: {json.dumps(bad, indent=2)}"

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, synthetic_server_url)

        # 1) Dark Obsidian & Light Archival Vellum contrast + <meta name="color-scheme"> across key pages
        for route in ("/", "/enrich", "/triage", "/workspace", "/browse"):
            resp = page.goto(f"{synthetic_server_url}{route}", wait_until="networkidle", timeout=30_000)
            _assert_strict_security_headers(resp, route)
            page.wait_for_timeout(150)

            # Force dark first
            if page.evaluate("() => document.documentElement.dataset.theme") != "dark":
                page.get_by_role("button", name="Switch to dark theme").click()
                page.wait_for_timeout(100)
            _audit_theme_tokens_and_meta(page, "dark", route)
            _run_vendored_axe_if_present(page, f"{route} (dark)")

            # Toggle to light and re-audit
            page.get_by_role("button", name="Switch to light theme").click()
            page.wait_for_timeout(100)
            _audit_theme_tokens_and_meta(page, "light", route)
            _run_vendored_axe_if_present(page, f"{route} (light)")

            # Restore dark theme cleanly
            page.get_by_role("button", name="Switch to dark theme").click()
            page.wait_for_timeout(80)

        # 2) AnalystDrawer `inert` when closed vs open, and FindModal Ctrl+K + focus trap + focus restore
        page.goto(f"{synthetic_server_url}/", wait_until="networkidle", timeout=30_000)
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)

        drawer_state_closed = page.evaluate(
            """() => {
                const el = document.querySelector("aside[aria-label='Local ASMIE Analyst Drawer']");
                if (!el) return null;
                return {
                    inertProp: Boolean(el.inert),
                    inertAttr: el.hasAttribute('inert'),
                    ariaHidden: el.getAttribute('aria-hidden'),
                };
            }"""
        )
        assert drawer_state_closed is not None
        assert drawer_state_closed["inertProp"] is True and drawer_state_closed["ariaHidden"] == "true", (
            f"Closed AnalystDrawer must have inert=true and aria-hidden=true: {drawer_state_closed}"
        )

        # Verify keyboard Tab sweep across page cannot focus inside closed AnalystDrawer
        for _ in range(25):
            page.keyboard.press("Tab")
            inside_drawer = page.evaluate(
                """() => {
                    const el = document.querySelector("aside[aria-label='Local ASMIE Analyst Drawer']");
                    return Boolean(el && el.contains(document.activeElement));
                }"""
            )
            assert inside_drawer is False, "Keyboard Tab entered closed inert AnalystDrawer!"

        # Open AnalystDrawer -> inert must be removed!
        analyst_btn = page.get_by_role("button", name="Analyst A")
        analyst_btn.click()
        page.wait_for_timeout(150)
        drawer_state_open = page.evaluate(
            """() => {
                const el = document.querySelector("aside[aria-label='Local ASMIE Analyst Drawer']");
                return {
                    inertProp: Boolean(el.inert),
                    inertAttr: el.hasAttribute('inert'),
                    ariaHidden: el.getAttribute('aria-hidden'),
                };
            }"""
        )
        assert drawer_state_open["inertProp"] is False and drawer_state_open["ariaHidden"] == "false", (
            f"Open AnalystDrawer must remove inert: {drawer_state_open}"
        )
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert page.evaluate(
            "() => Boolean(document.querySelector(\"aside[aria-label='Local ASMIE Analyst Drawer']\")?.inert)"
        ) is True

        # Focus Find button as trigger, press Ctrl+K to open FindModal, verify focus trap & Escape focus restore
        find_trigger = page.get_by_role("button", name="Find F")
        find_trigger.focus()
        page.keyboard.press("Control+k")
        find_dialog = page.locator("div[role='dialog'][aria-label='Global Boresight Search']")
        find_dialog.wait_for(state="visible", timeout=10_000)
        assert find_dialog.get_attribute("aria-modal") == "true"

        for _ in range(18):
            page.keyboard.press("Tab")
            trapped = page.evaluate(
                """() => {
                    const dlg = document.querySelector("div[role='dialog'][aria-label='Global Boresight Search']");
                    return Boolean(dlg && dlg.contains(document.activeElement));
                }"""
            )
            assert trapped is True, "Tab escaped FindModal focus trap!"

        for _ in range(6):
            page.keyboard.press("Shift+Tab")
            trapped = page.evaluate(
                """() => {
                    const dlg = document.querySelector("div[role='dialog'][aria-label='Global Boresight Search']");
                    return Boolean(dlg && dlg.contains(document.activeElement));
                }"""
            )
            assert trapped is True, "Shift+Tab escaped FindModal focus trap!"

        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert find_dialog.count() == 0
        restored_label = page.evaluate("() => (document.activeElement?.textContent || '').trim()")
        assert "Find" in restored_label, f"Focus was not restored to Find trigger after Escape: {restored_label!r}"

        # Also verify Cmd/Ctrl+K works even while focused inside a text input on /browse
        page.goto(f"{synthetic_server_url}/browse", wait_until="networkidle", timeout=30_000)
        search_inp = page.locator("input[aria-label='Search reports']")
        search_inp.focus()
        page.keyboard.press("Control+k")
        find_dialog.wait_for(state="visible", timeout=10_000)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert find_dialog.count() == 0
        assert page.evaluate("() => document.activeElement?.getAttribute('aria-label')") == "Search reports"

        # 3) OpticalPolarLens keyboard-focusable SVG (role="group", tabIndex=0, Enter activation)
        page.goto(f"{synthetic_server_url}/?lens=polar", wait_until="networkidle", timeout=30_000)
        polar_svg = page.locator("svg[aria-label*='Optical Polar']")
        polar_svg.wait_for(state="visible", timeout=15_000)
        assert polar_svg.get_attribute("role") == "group"
        first_arc = polar_svg.locator("path[role='button'][tabindex='0']").first
        first_arc.wait_for(state="visible", timeout=10_000)
        first_arc.focus()
        page.keyboard.press("Enter")
        page.locator("aside[aria-label='Live Intelligence Rail']").wait_for(state="visible", timeout=10_000)
        page.get_by_text("ALL 18 CLASSES").first.wait_for(state="visible", timeout=10_000)

        # 4) EnrichPage sortable headers with `aria-sort`
        page.goto(f"{synthetic_server_url}/enrich", wait_until="networkidle", timeout=30_000)
        page.get_by_role("button", name="Load Sample Multi-Scanner Payload").click()
        page.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=20_000)

        pri_th = page.locator("th").filter(has=page.get_by_role("button", name=re.compile(r"^Priority")))
        epss_th = page.locator("th").filter(has=page.get_by_role("button", name=re.compile(r"^EPSS")))
        assert pri_th.get_attribute("aria-sort") == "ascending"
        assert epss_th.get_attribute("aria-sort") == "none"

        epss_th.get_by_role("button").click()
        assert epss_th.get_attribute("aria-sort") == "descending"
        assert pri_th.get_attribute("aria-sort") == "none"

        epss_th.get_by_role("button").click()
        assert epss_th.get_attribute("aria-sort") == "ascending"

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_responsive_mobile_and_tablet_zero_horizontal_overflow(
    synthetic_server_url: str,
) -> None:
    """Assert zero horizontal overflow (scrollWidth <= innerWidth + 2) at 390x844 and 768x1024."""
    pw_mod = _require_playwright_and_dist()
    routes = ["/", "/enrich", "/triage", "/workspace", "/browse"]
    viewports = [("mobile-390x844", 390, 844), ("tablet-768x1024", 768, 1024)]

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 390, "height": 844})
        log = _attach_strict_monitors(page, synthetic_server_url)

        for vp_name, width, height in viewports:
            page.set_viewport_size({"width": width, "height": height})
            for route in routes:
                resp = page.goto(f"{synthetic_server_url}{route}", wait_until="networkidle", timeout=30_000)
                _assert_strict_security_headers(resp, f"{vp_name} {route}")
                page.wait_for_timeout(250)

                metrics = page.evaluate(
                    """() => ({
                        innerWidth: window.innerWidth,
                        scrollWidth: document.documentElement.scrollWidth,
                        bodyScrollWidth: document.body.scrollWidth,
                    })"""
                )
                assert metrics["scrollWidth"] <= metrics["innerWidth"] + 2, (
                    f"Horizontal overflow on {vp_name} {route}: {metrics}"
                )

                # Also verify populated /enrich table stays wrapped with zero page-level overflow
                if route == "/enrich":
                    page.get_by_role("button", name="Load Sample Multi-Scanner Payload").click()
                    page.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=20_000)
                    page.wait_for_timeout(150)
                    m_pop = page.evaluate(
                        "() => ({ innerWidth: window.innerWidth, scrollWidth: document.documentElement.scrollWidth })"
                    )
                    assert m_pop["scrollWidth"] <= m_pop["innerWidth"] + 2, (
                        f"Horizontal overflow on populated {vp_name} /enrich: {m_pop}"
                    )

                # Also verify /browse notes tab stays overflow-free
                if route == "/browse":
                    page.get_by_role("tab", name=re.compile(r"Custom Notes")).click()
                    page.wait_for_timeout(200)
                    m_notes = page.evaluate(
                        "() => ({ innerWidth: window.innerWidth, scrollWidth: document.documentElement.scrollWidth })"
                    )
                    assert m_notes["scrollWidth"] <= m_notes["innerWidth"] + 2, (
                        f"Horizontal overflow on {vp_name} /browse?tab=notes: {m_notes}"
                    )

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_degraded_readonly_mode(tmp_path: Path) -> None:
    """Verify --readonly renders visible READ-ONLY badge, disables note/delete/engagement writes, 0 errors."""
    pw_mod = _require_playwright_and_dist()
    db_path = _build_synthetic_db(tmp_path / "boresight.db")

    with _run_boresight_server(db_path, tmp_path, readonly=True, disable_llm=True) as url:
        with pw_mod.sync_playwright() as p:
            browser = _launch_chromium(p)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            log = _attach_strict_monitors(page, url)

            # Atlas displays READ-ONLY badge
            resp = page.goto(f"{url}/", wait_until="networkidle", timeout=30_000)
            _assert_strict_security_headers(resp, "/ --readonly")
            page.get_by_text("READ-ONLY").first.wait_for(state="visible", timeout=10_000)

            # /browse?tab=notes disables Create, Edit, and Delete controls
            page.goto(f"{url}/browse?tab=notes", wait_until="networkidle", timeout=30_000)
            page.get_by_text("READ-ONLY").first.wait_for(state="visible", timeout=10_000)
            page.get_by_text("Read-Only Mode:").first.wait_for(state="visible", timeout=10_000)
            assert page.locator("#n-title").is_disabled()
            assert page.locator("#n-body").is_disabled()
            assert page.get_by_role("button", name=re.compile(r"Save Local Note")).is_disabled()
            assert page.get_by_role("button", name="Edit", exact=True).first.is_disabled()
            assert page.get_by_role("button", name="Delete", exact=True).first.is_disabled()

            # /workspace disables engagement creation
            page.goto(f"{url}/workspace", wait_until="networkidle", timeout=30_000)
            page.get_by_text("Read-Only Mode Active:").first.wait_for(state="visible", timeout=10_000)
            assert page.locator("#eng-name").is_disabled()
            assert page.get_by_role("button", name="Create Engagement").is_disabled()

            # /system surfaces READ-ONLY DB badge cleanly
            page.goto(f"{url}/system", wait_until="networkidle", timeout=30_000)
            page.get_by_text("READ-ONLY DB").first.wait_for(state="visible", timeout=10_000)

            _collect_csp_violations(page, log)
            browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_degraded_embedder_only_deterministic_triage(synthetic_server_url: str) -> None:
    """Verify --embedder-only (no LLM) runs /triage in mode='deterministic' (200 OK, not 503) + finding_draft_md."""
    pw_mod = _require_playwright_and_dist()

    health = httpx.get(f"{synthetic_server_url}/api/v1/system/health", timeout=10.0).json()
    assert health["asmie"]["available"] is False, f"Expected embedder-only mode, got {health['asmie']}"

    triage_payloads: List[Dict[str, Any]] = []

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, synthetic_server_url)

        def _capture_triage(resp) -> None:
            if resp.url.endswith("/api/v1/triage"):
                assert resp.status == 200, f"Expected 200 deterministic triage, got {resp.status}"
                triage_payloads.append(resp.json())

        page.on("response", _capture_triage)

        # Atlas displays Embedder-Only pill & drawer shows offline embedder-only guidance
        page.goto(f"{synthetic_server_url}/", wait_until="networkidle", timeout=30_000)
        page.get_by_text("Embedder-Only").first.wait_for(state="visible", timeout=10_000)
        page.get_by_role("button", name="Analyst A").click()
        page.get_by_text("Embedder-Only · Local GGUF unavailable").first.wait_for(state="visible", timeout=10_000)
        assert page.locator("aside[aria-label='Local ASMIE Analyst Drawer'] textarea").is_disabled()
        page.keyboard.press("Escape")

        # /triage runs cleanly in deterministic mode without 503
        resp = page.goto(f"{synthetic_server_url}/triage", wait_until="networkidle", timeout=30_000)
        _assert_strict_security_headers(resp, "/triage")
        page.get_by_text("Deterministic Heuristic Triage Mode:").first.wait_for(state="visible", timeout=10_000)
        page.get_by_role("button", name="Load Example SSRF Finding").click()
        page.get_by_role("button", name="Run Pre-Report Triage →").click()

        page.get_by_text("mode: deterministic").first.wait_for(state="visible", timeout=20_000)
        page.get_by_text("Deterministic Verdict:").first.wait_for(state="visible", timeout=10_000)

        assert len(triage_payloads) == 1
        data = triage_payloads[0]
        assert data.get("mode") == "deterministic"
        assert isinstance(data.get("finding_draft_md"), str) and len(data["finding_draft_md"].strip()) > 60

        # Switch to Submission-Ready Draft tab and verify rendered Markdown draft
        page.get_by_role("tab", name=re.compile(r"Submission-Ready Draft")).click()
        page.get_by_text("SUBMISSION-READY H1 FINDING DRAFT").first.wait_for(state="visible", timeout=10_000)
        assert "SSRF" in page.inner_text("main")

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.synthetic
def test_synthetic_api_token_auth_modal_unlock_and_healthz(tmp_path: Path) -> None:
    """Verify BORESIGHT_API_TOKEN:
    - /healthz works without token (200 OK) while /api/v1/system/health returns 401
    - SPA triggers TokenModal on 401
    - Entering the token unlocks /api/v1/system/health AND Command Deck cleanly
    """
    pw_mod = _require_playwright_and_dist()
    db_path = _build_synthetic_db(tmp_path / "boresight.db")
    secret_tok = "bs-wave2-qa-token-98765"

    with _run_boresight_server(db_path, tmp_path, api_token=secret_tok, disable_llm=True) as url:
        # Unauthenticated liveness probe works; API health requires token
        hz = httpx.get(f"{url}/healthz", timeout=10.0)
        assert hz.status_code == 200 and hz.json()["status"] == "alive"
        unauth_health = httpx.get(f"{url}/api/v1/system/health", timeout=10.0)
        assert unauth_health.status_code == 401

        health_statuses: List[int] = []
        sem_statuses: List[int] = []

        with pw_mod.sync_playwright() as p:
            browser = _launch_chromium(p)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            log = _attach_strict_monitors(page, url, allow_api_statuses=(401,))

            def _track_unlock(resp) -> None:
                if resp.url.endswith("/api/v1/system/health"):
                    health_statuses.append(resp.status)
                elif "/api/semantic-map" in resp.url:
                    sem_statuses.append(resp.status)

            page.on("response", _track_unlock)

            resp = page.goto(f"{url}/", wait_until="networkidle", timeout=30_000)
            _assert_strict_security_headers(resp, "/ (token auth)")

            # TokenModal opens automatically on 401
            token_dlg = page.locator("div[role='dialog'][aria-labelledby='token-modal-title']")
            token_dlg.wait_for(state="visible", timeout=10_000)
            assert 401 in health_statuses

            # Enter bearer token and unlock, waiting cleanly for Command Deck /api/semantic-map 200
            page.locator("#bs-api-token-input").fill(secret_tok)
            with page.expect_response(
                lambda r: "/api/semantic-map" in r.url and r.status == 200, timeout=15_000
            ):
                page.get_by_role("button", name="Unlock Local Session").click()
            token_dlg.wait_for(state="hidden", timeout=10_000)

            # Both /api/v1/system/health AND Command Deck Semantic Map must unlock cleanly to 200!
            page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)
            page.wait_for_timeout(300)
            assert 200 in health_statuses, f"/api/v1/system/health did not succeed after token unlock: {health_statuses}"
            assert 200 in sem_statuses, (
                f"Command Deck /api/semantic-map did not auto-unlock after TokenModal submit: {sem_statuses}"
            )
            assert page.get_by_text("Local Boresight Backend Offline").count() == 0

            _collect_csp_violations(page, log)
            browser.close()

        _assert_clean_monitors(log, allow_console_substrings=("401", "Unauthorized"))


@pytest.mark.synthetic
def test_synthetic_operator_workflows_e2e_enrich_triage_workspace_system_browse(tmp_path: Path) -> None:
    """End-to-end verification of all new Wave 1 operator workflows on isolated corpus + state DB:
    - /enrich: Policy Gate (fail_on, epss_threshold_pct), limit=3, CSV download, Pin to Engagement, Baseline Diff (NEW/FIXED/ESCALATED)
    - /triage: 5-platform template switcher + interactive CVSS 3.1 calculator updating severity
    - /workspace: Create engagement, view pinned artifacts, delete cleanly
    - /system: Safe Local Ops cards (Run Doctor, Verify Pack, Inspect Models, Verify Chain)
    - /browse: Custom Notes initial count on load, Create -> Edit -> Confirm Delete
    """
    pw_mod = _require_playwright_and_dist()
    db_path = _build_synthetic_db(tmp_path / "boresight.db")
    state_db_path = tmp_path / "boresight_state.db"

    baseline_scan = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "CVE-2021-41773",
                    "info": {
                        "name": "Apache HTTP Server 2.4.49 Path Traversal and File Disclosure",
                        "severity": "high",
                        "classification": {"cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"]},
                    },
                    "host": "https://static.edge.example",
                    "matched-at": "https://static.edge.example/cgi-bin/.%2e/etc/passwd",
                }
            ),
            json.dumps(
                {
                    "template-id": "webhook-ssrf-redirect",
                    "info": {
                        "name": "SSRF via webhook avatar redirect to cloud IMDS",
                        "severity": "medium",
                        "classification": {"cwe-id": ["CWE-918"]},
                    },
                    "host": "https://api.app.example",
                    "matched-at": "https://api.app.example/v2/webhooks/test",
                }
            ),
        ]
    )
    current_scan = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "CVE-2024-3400",
                    "info": {
                        "name": "PAN-OS GlobalProtect Arbitrary File Creation & Command Injection",
                        "severity": "critical",
                        "classification": {"cve-id": ["CVE-2024-3400"], "cwe-id": ["CWE-77"]},
                    },
                    "host": "https://vpn.edge.example",
                    "matched-at": "https://vpn.edge.example/ssl-vpn/hipreport.esp",
                }
            ),
            json.dumps(
                {
                    "template-id": "webhook-ssrf-redirect",
                    "info": {
                        "name": "SSRF via webhook avatar redirect to cloud IMDS",
                        "severity": "critical",
                        "classification": {"cwe-id": ["CWE-918"]},
                    },
                    "host": "https://api.app.example",
                    "matched-at": "https://api.app.example/v2/webhooks/test",
                }
            ),
        ]
    )

    enrich_req_bodies: List[Dict[str, Any]] = []
    triage_req_bodies: List[Dict[str, Any]] = []

    with _run_boresight_server(
        db_path, tmp_path, disable_llm=True, state_db_path=state_db_path
    ) as url:
        with pw_mod.sync_playwright() as p:
            browser = _launch_chromium(p)
            context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
            page = context.new_page()
            log = _attach_strict_monitors(page, url)

            def _capture_req(req) -> None:
                if req.method == "POST" and req.url.endswith("/api/v1/enrich"):
                    try:
                        enrich_req_bodies.append(json.loads(req.post_data or "{}"))
                    except Exception:
                        pass
                elif req.method == "POST" and req.url.endswith("/api/v1/triage"):
                    try:
                        triage_req_bodies.append(json.loads(req.post_data or "{}"))
                    except Exception:
                        pass

            page.on("request", _capture_req)

            # ---- 1) /enrich: Policy Gate, limit=3, CSV download, Pin to Engagement, Baseline Diff ----
            resp = page.goto(f"{url}/enrich", wait_until="networkidle", timeout=30_000)
            _assert_strict_security_headers(resp, "/enrich")

            # Assert default Precedents / finding == 3, configure fail_on=kev & epss=70
            assert page.locator("select[aria-label='Precedents per finding']").input_value() == "3"
            page.locator("select[aria-label='CI Policy Gate threshold']").select_option("kev")
            page.locator("input[aria-label='EPSS threshold percentage']").fill("70")

            page.get_by_role("button", name="Load Sample Multi-Scanner Payload").click()
            page.get_by_text("POLICY GATE (KEV): FAIL").first.wait_for(state="visible", timeout=20_000)
            assert enrich_req_bodies and enrich_req_bodies[-1].get("limit") == 3
            assert enrich_req_bodies[-1].get("fail_on") == "kev"
            assert enrich_req_bodies[-1].get("epss_threshold_pct") == 70

            # CSV export triggers valid downloadable .csv
            with page.expect_download(timeout=10_000) as dl_info:
                page.get_by_role("button", name="Download .csv").click()
            dl = dl_info.value
            assert dl.suggested_filename.endswith(".csv")
            csv_path = tmp_path / dl.suggested_filename
            dl.save_as(str(csv_path))
            csv_text = csv_path.read_text(encoding="utf-8")
            assert "CVE-2024-3400" in csv_text and "Priority" in csv_text

            # Pin to Engagement from /enrich
            page.get_by_role("button", name="Pin to Engagement").click()
            pin_dlg = page.locator("div[role='dialog'][aria-label='Pin to Engagement']")
            pin_dlg.wait_for(state="visible", timeout=10_000)
            pin_dlg.locator("input[aria-label='New engagement name']").fill("Wave2 QA Enrich Pin")
            pin_dlg.get_by_role("button", name="Save Pin").click()
            page.get_by_text("Pinned to wave2-qa-enrich-pin").first.wait_for(state="visible", timeout=10_000)

            # Compare vs Baseline (Diff) tab: NEW + FIXED + ESCALATED
            page.get_by_role("tab", name="Compare vs Baseline (Diff)").click()
            page.locator("textarea[aria-label='Baseline scan payload']").fill(baseline_scan)
            page.locator("textarea[aria-label='Scanner payload content']").fill(current_scan)
            page.get_by_role("button", name="Compare vs Baseline →").click()
            diff_sec = page.locator("section[aria-label='Scan Baseline Diff Results']")
            diff_sec.wait_for(state="visible", timeout=20_000)
            diff_txt = diff_sec.inner_text()
            assert "1 New" in diff_txt and "1 Escalated" in diff_txt and "1 Fixed" in diff_txt, (
                f"Expected 1 New, 1 Escalated, 1 Fixed in diff results:\n{diff_txt}"
            )
            assert diff_sec.locator("tbody").get_by_text("NEW", exact=True).count() >= 1
            assert diff_sec.locator("tbody").get_by_text("ESCALATED", exact=True).count() >= 1
            assert diff_sec.locator("tbody").get_by_text("FIXED", exact=True).count() >= 1

            # ---- 2) /triage: 5-platform template switcher + interactive CVSS 3.1 calculator ----
            page.goto(f"{url}/triage", wait_until="networkidle", timeout=30_000)
            tpl_sel = page.locator("#t-tpl")
            tpl_values = tpl_sel.locator("option").evaluate_all("els => els.map(e => e.value)")
            assert tpl_values == ["h1", "bugcrowd", "intigriti", "jira", "ghsa"], (
                f"Expected all 5 triage templates, got {tpl_values}"
            )

            # Interactive CVSS 3.1 calculator updates severity_claim dynamically
            page.get_by_role("button", name="CVSS 3.1 Calculator").click()
            cvss_box = page.locator("section[aria-label='Offline CVSS 3.1 Base Score Calculator']")
            cvss_box.wait_for(state="visible", timeout=10_000)
            assert "8.2 (HIGH)" in cvss_box.inner_text()

            # Escalate to Scope=Changed, I=High, A=High -> 10.0 CRITICAL
            cvss_box.locator("div[role='group'][aria-label='Scope (S)']").get_by_role("button", name="Changed", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Integrity (I)']").get_by_role("button", name="High", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Availability (A)']").get_by_role("button", name="High", exact=True).click()
            assert "10.0 (CRITICAL)" in cvss_box.inner_text()
            assert page.locator("#t-sev").input_value() == "critical"

            # Lower to AV=Physical, Scope=Unchanged, C=Low, I=None, A=None -> LOW
            cvss_box.locator("div[role='group'][aria-label='Attack Vector (AV)']").get_by_role("button", name="Physical", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Scope (S)']").get_by_role("button", name="Unchanged", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Confidentiality (C)']").get_by_role("button", name="Low", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Integrity (I)']").get_by_role("button", name="None", exact=True).click()
            cvss_box.locator("div[role='group'][aria-label='Availability (A)']").get_by_role("button", name="None", exact=True).click()
            assert page.locator("#t-sev").input_value() == "low"

            # Exercise template switching (bugcrowd & jira) in deterministic triage
            page.get_by_role("button", name="Load Example SSRF Finding").click()
            for tpl_id in ("bugcrowd", "jira"):
                tpl_sel.select_option(tpl_id)
                page.get_by_role("button", name="Run Pre-Report Triage →").click()
                page.get_by_role("tab", name=f"Submission-Ready Draft ({tpl_id.upper()})").wait_for(
                    state="visible", timeout=15_000
                )
                assert triage_req_bodies[-1].get("template") == tpl_id
                page.get_by_role("tab", name=f"Submission-Ready Draft ({tpl_id.upper()})").click()
                page.get_by_text(f"SUBMISSION-READY {tpl_id.upper()} FINDING DRAFT").first.wait_for(
                    state="visible", timeout=10_000
                )

            # ---- 3) /workspace: verify pinned enrich artifact, create engagement, pin note, delete cleanly ----
            page.goto(f"{url}/workspace", wait_until="networkidle", timeout=30_000)
            page.get_by_text("Wave2 QA Enrich Pin").first.wait_for(state="visible", timeout=10_000)
            page.get_by_text("Pinned Artifacts (1)").first.wait_for(state="visible", timeout=10_000)

            page.locator("#eng-name").fill("Wave2 Smoke Workspace")
            page.locator("#eng-prog").fill("Shopify")
            page.locator("#eng-scope").fill("api.shopify.test, checkout.shopify.test")
            page.locator("#eng-notes").fill("Isolated temp state DB verification.")
            page.get_by_role("button", name="Create Engagement").click()
            page.wait_for_url(re.compile(r"/workspace/wave2-smoke-workspace"), timeout=10_000)
            page.get_by_text("Created engagement").first.wait_for(state="visible", timeout=10_000)

            page.locator("input[aria-label='Artifact title']").fill("Pinned SSRF Proof")
            page.locator("textarea[aria-label='Artifact markdown body']").fill("Confirmed IMDS redirect.")
            page.get_by_role("button", name="Pin Artifact to Workspace").click()
            page.get_by_text("Pinned SSRF Proof").first.wait_for(state="visible", timeout=10_000)

            # Delete both test engagements cleanly
            for eng_name in ("Wave2 Smoke Workspace", "Wave2 QA Enrich Pin"):
                page.locator(f"button[aria-label='Delete engagement {eng_name}']").click()
                page.get_by_role("button", name="Confirm", exact=True).click()
                page.wait_for_timeout(300)
            page.get_by_text("Engagements (0)").first.wait_for(state="visible", timeout=10_000)

            # ---- 4) /system: Safe Local Ops cards (Run Doctor, Verify Pack, Inspect Models, Verify Chain) ----
            page.goto(f"{url}/system", wait_until="networkidle", timeout=30_000)
            page.get_by_text("Safe Offline Local Operations").first.wait_for(state="visible", timeout=10_000)

            page.get_by_role("button", name="Run Doctor").click()
            page.locator("text=/ALL CHECKS PASSED|ISSUES DETECTED/").first.wait_for(state="visible", timeout=15_000)

            page.get_by_role("button", name="Verify Pack").click()
            page.locator("text=/PACK SHA-256 VERIFIED|PACK CHECK FAILED/").first.wait_for(
                state="visible", timeout=15_000
            )

            page.get_by_role("button", name="Inspect Models").click()
            page.locator("text=/all-MiniLM|qwen2\\.5/i").first.wait_for(state="visible", timeout=15_000)

            page.get_by_role("button", name="Verify Chain").click()
            page.get_by_text(re.compile(r"CHAIN VERIFIED")).first.wait_for(state="visible", timeout=15_000)

            # ---- 5) /browse: Custom Notes count on load, Create -> Edit -> Confirm Delete ----
            page.goto(f"{url}/browse", wait_until="networkidle", timeout=30_000)
            notes_tab = page.get_by_role("tab", name="Custom Notes (1)")
            notes_tab.wait_for(state="visible", timeout=10_000)
            notes_tab.click()
            page.get_by_text("Initial Seeded Research Note").first.wait_for(state="visible", timeout=10_000)

            # Create new note
            page.locator("#n-title").fill("Wave2 E2E Custom Note")
            page.locator("#n-slug").fill("wave2-e2e-note")
            page.locator("#n-prog").fill("Shopify")
            page.locator("#n-tags").fill("ssrf, qa")
            page.locator("#n-body").fill("## Initial Body\nVerified allowlist bypass.")
            page.get_by_role("button", name="Save Local Note →").click()
            page.get_by_text("Wave2 E2E Custom Note").first.wait_for(state="visible", timeout=10_000)
            page.get_by_role("tab", name="Custom Notes (2)").wait_for(state="visible", timeout=10_000)

            # Edit note
            note_card = page.locator("div", has=page.get_by_text("Wave2 E2E Custom Note")).filter(
                has=page.get_by_role("button", name="Edit", exact=True)
            ).last
            note_card.get_by_role("button", name="Edit", exact=True).click()
            page.get_by_text("Edit Note (wave2-e2e-note)").first.wait_for(state="visible", timeout=10_000)
            page.locator("#n-title").fill("Wave2 E2E Custom Note Edited")
            page.locator("#n-body").fill("## Updated Body\nConfirmed patched after retest.")
            page.get_by_role("button", name="Update Local Note →").click()
            page.get_by_text("Wave2 E2E Custom Note Edited").first.wait_for(state="visible", timeout=10_000)

            # Confirm Delete
            edited_card = page.locator("div", has=page.get_by_text("Wave2 E2E Custom Note Edited")).filter(
                has=page.get_by_role("button", name="Delete", exact=True)
            ).last
            edited_card.get_by_role("button", name="Delete", exact=True).click()
            edited_card.get_by_role("button", name="Confirm Delete", exact=True).click()
            page.get_by_text('Deleted note "wave2-e2e-note".').first.wait_for(state="visible", timeout=10_000)
            page.get_by_role("tab", name="Custom Notes (1)").wait_for(state="visible", timeout=10_000)

            _collect_csp_violations(page, log)
            context.close()
            browser.close()

    _assert_clean_monitors(log)


# ===========================================================================
# 2. FULL-CORPUS LIVE SNAPSHOT E2E VERIFICATION (Requires data/boresight.db)
# ===========================================================================


@pytest.fixture(scope="module")
def live_server_url(snapshot_db_path: Path, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    _require_playwright_and_dist()
    # Inject a synthetic XSS + tracking-pixel report into the disposable snapshot DB for live browser testing
    conn = sqlite3.connect(str(snapshot_db_path))
    try:
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, weakness, votes, substate,
                summary, body, detail_at, detail_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), 200)
            ON CONFLICT(id) DO UPDATE SET body=excluded.body, summary=excluded.summary
            """,
            (
                9999991,
                "Verifier XSS and Tracking Pixel Neutralization Probe",
                "shopify",
                "Shopify",
                "high",
                "Cross-site Scripting (XSS) - Stored",
                10,
                "resolved",
                "Summary with <script>window.__bs_xss_sum=1</script> and ![px](https://evil.invalid/summary-pixel.png)",
                (
                    "## PoC\n\n"
                    "<script>window.__bs_xss_body=1</script>\n\n"
                    '<img src="https://evil.invalid/raw-html-pixel.png" onerror="window.__bs_xss_img=1" />\n\n'
                    "![tracker](https://evil.invalid/md-pixel.png)\n\n"
                    "[bad link](javascript:window.__bs_xss_js=1)\n\n"
                    "[safe link](https://hackerone.com/reports/341876)\n\n"
                    "```http\n"
                    "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\n"
                    "Host: 169.254.169.254\n"
                    "```\n"
                ),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    state_dir = tmp_path_factory.mktemp("boresight_live_ui_state")
    snap_key = snapshot_db_path.parent / ".receipt_key"
    # Keep live portable pack dir visible read-only for /system Verify Pack while using isolated snapshot DB + copied key
    extra_env = {
        "BORESIGHT_DATA_DIR": str(REPO_ROOT / "data"),
        "BORESIGHT_RECEIPT_KEY": str(snap_key if snap_key.exists() else (state_dir / ".receipt_key")),
        "BORESIGHT_ASPX_CACHE_DIR": str(state_dir / ".aspx_cache"),
        "BORESIGHT_ASPX_DISK_CACHE": "0",
    }
    try:
        with _run_boresight_server(
            snapshot_db_path,
            state_dir,
            extra_env=extra_env,
        ) as url:
            yield url
    finally:
        # Clean up synthetic XSS probe report so session-scoped snapshot stays at exact 15,316 rows
        c_clean = sqlite3.connect(str(snapshot_db_path))
        try:
            c_clean.execute("DELETE FROM reports WHERE id = 9999991")
            c_clean.commit()
        finally:
            c_clean.close()


@pytest.mark.full_corpus
def test_playwright_all_routes_zero_external_requests_and_xss_neutralized(
    live_server_url: str, snapshot_db_path: Path
) -> None:
    pw_mod = _require_playwright_and_dist()

    conn = sqlite3.connect(str(snapshot_db_path))
    try:
        row = conn.execute(
            "SELECT id FROM reports WHERE body IS NOT NULL AND length(body) > 200 AND id < 9000000 ORDER BY votes DESC LIMIT 1"
        ).fetchone()
        real_report_id = int(row[0]) if row else 9999991
    finally:
        conn.close()

    routes = [
        "/",
        "/api/docs",
        "/analyst",
        "/triage",
        "/enrich",
        "/workspace",
        "/browse",
        "/class/SSRF",
        "/program/shopify",
        f"/report/{real_report_id}",
        "/bypasses",
        "/bypasses/ssrf",
        "/payloads",
        "/cves",
        "/cve/CVE-2021-41773",
        "/system",
    ]

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        log = _attach_strict_monitors(page, live_server_url)

        for route in routes:
            resp = page.goto(f"{live_server_url}{route}", wait_until="networkidle", timeout=30_000)
            _assert_strict_security_headers(resp, route)
            page.wait_for_timeout(300)
            body_text = page.inner_text("body")
            assert len(body_text.strip()) > 20, f"Route {route} rendered empty body"

        # Verify XSS & tracking-pixel neutralization on synthetic report #9999991
        page.goto(f"{live_server_url}/report/9999991", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(400)
        xss_flags = page.evaluate(
            "() => ({sum: window.__bs_xss_sum, body: window.__bs_xss_body, img: window.__bs_xss_img, js: window.__bs_xss_js})"
        )
        assert all(v is None for v in xss_flags.values()), f"XSS executed: {xss_flags}"
        assert page.locator("img[src*='evil.invalid']").count() == 0, "Remote tracking-pixel <img> was NOT neutralized!"
        assert page.locator("a[href^='javascript:']").count() == 0, "javascript: link was NOT stripped!"
        assert page.locator("a[href='https://evil.invalid/md-pixel.png'][rel*='noopener']").count() >= 1

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.full_corpus
def test_playwright_triage_program_profile_rates_render(live_server_url: str) -> None:
    """Verify /triage correctly parses `program_profile.closed_as` returned by `boresight_get_program_history`."""
    pw_mod = _require_playwright_and_dist()

    mock_triage = {
        "duplicate_risk": 42,
        "informative_risk": 18,
        "predicted_class": "SSRF",
        "predicted_class_name": "Server-Side Request Forgery",
        "predicted_cwe": "CWE-918",
        "predicted_severity": "high",
        "estimated_bounty_usd": {"min": 1500, "median": 5000, "max": 12000},
        "verdict_summary": "High-impact SSRF with clear metadata read.",
        "impact_strengthening_steps": ["Show IAM role credential retrieval"],
        "nearest_neighbors": [],
        "rejected_precedents": [],
        "program_profile": {
            "program": "Shopify",
            "total_reports": 400,
            "bounties_usd": 1200000,
            "closed_as": [
                {"status": "Valid", "reports": 300},
                {"status": "Informative", "reports": 60},
                {"status": "Duplicate", "reports": 40},
            ],
        },
        "receipt": {"receipt_id": "rcpt_mock", "receipt_hmac": "a" * 64, "tool_name": "boresight_triage"},
        "telemetry": {"decode_tok_per_sec": 11.2, "latency_ms": 1200},
    }

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.route(
            "**/api/v1/triage",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps(mock_triage),
            ),
        )
        page.goto(f"{live_server_url}/triage", wait_until="networkidle", timeout=30_000)
        page.get_by_role("button", name="Load Example SSRF Finding").click()
        page.get_by_role("button", name="Run Pre-Report Triage →").click()
        page.wait_for_selector("text=Program Historical Profile", timeout=10_000)
        txt = page.inner_text("body")
        browser.close()

    low = txt.lower()
    assert "75%" in low and "valid" in low, f"Triage UI failed to render Valid rate! Body:\n{txt}"
    assert "15%" in low and "informative" in low
    assert "10%" in low and "duplicate" in low


@pytest.mark.full_corpus
def test_playwright_lateral_payloads_wildcard_and_system_100pct(live_server_url: str) -> None:
    """Verify /payloads (11 lateral sources + slash-delimited topic) and /system (100% H1 + Safe Local Ops)."""
    pw_mod = _require_playwright_and_dist()

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, live_server_url)

        page.goto(f"{live_server_url}/payloads", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(350)
        p_txt = page.inner_text("body")
        for src in (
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
        ):
            assert src in p_txt, f"Lateral source '{src}' missing on /payloads"

        page.goto(f"{live_server_url}/payloads?source=MITRE-ATTACK", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(300)
        assert "ATT&CK / Initial Access" in page.inner_text("body")

        page.goto(
            f"{live_server_url}/payloads/ATT%26CK%20%2F%20Initial%20Access",
            wait_until="networkidle",
            timeout=30_000,
        )
        page.wait_for_timeout(350)
        topic_txt = page.inner_text("body")
        assert "ATT&CK / Initial Access" in topic_txt and "MITRE-ATTACK" in topic_txt

        # /system showing 100.0% H1 sync + 11 lateral sources + Safe Local Ops passing on rebuilt pack
        page.goto(f"{live_server_url}/system", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(450)
        sys_txt = page.inner_text("body")
        assert "100%" in sys_txt or "100.0%" in sys_txt, f"Expected 100% H1 sync on /system:\n{sys_txt[:1000]}"
        assert "10,088" in sys_txt
        assert "MITRE-ATTACK" in sys_txt and "Exploit-DB" in sys_txt and "SigmaHQ" in sys_txt

        # Run Safe Local Ops against live rebuilt portable pack and runtime
        page.get_by_role("button", name="Run Doctor").click()
        page.get_by_text("ALL CHECKS PASSED").first.wait_for(state="visible", timeout=20_000)

        page.get_by_role("button", name="Verify Pack").click()
        page.get_by_text("PACK SHA-256 VERIFIED").first.wait_for(state="visible", timeout=30_000)

        page.get_by_role("button", name="Verify Chain").click()
        page.get_by_text(re.compile(r"CHAIN VERIFIED")).first.wait_for(state="visible", timeout=15_000)

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.full_corpus
def test_playwright_v02_five_lenses_shortcuts_and_responsive_viewports(live_server_url: str) -> None:
    """Deep QA for all 5 Command Deck lenses, Optical Starburst, keyboard shortcuts,
    Polar callout rail clearance, and responsive zero-overflow checks at 1440x900 and 1024x768."""
    pw_mod = _require_playwright_and_dist()
    neighbors_calls: List[str] = []

    def _check_no_overflow(page: Any, label: str) -> None:
        metrics = page.evaluate(
            """() => {
                const vw = window.innerWidth;
                const sw = document.documentElement.scrollWidth;
                const hdr = document.querySelector('header');
                const hdrRight = hdr ? hdr.getBoundingClientRect().right : 0;
                return { vw, sw, hdrRight };
            }"""
        )
        assert metrics["sw"] <= metrics["vw"], f"Horizontal overflow on {label}: {metrics}"
        assert metrics["hdrRight"] <= metrics["vw"] + 1, f"Header clipped on {label}: {metrics}"

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        log = _attach_strict_monitors(page, live_server_url)

        def _track_neighbors(resp) -> None:
            if resp.url.startswith(live_server_url) and "/api/semantic-neighbors/" in resp.url and resp.status == 200:
                neighbors_calls.append(resp.url)

        page.on("response", _track_neighbors)

        # ---- LENS 1: Semantic Map (default [1]) + Click H1 dot -> Optical Starburst + Rail ----
        root_resp = page.goto(f"{live_server_url}/", wait_until="networkidle", timeout=30_000)
        _assert_strict_security_headers(root_resp, "/")
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)
        page.get_by_text("18,972").first.wait_for(state="visible", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens1 semantic")

        # Temporarily hide beacons + lateral/KEV overlays so clicking #341876 hits the H1 report dot
        # cleanly rather than an overlapping higher-priority Lateral/KEV point in SpatialGrid.
        page.get_by_role("button", name="Beacons").click()
        page.get_by_role("button", name="+ Lateral (11)").click()
        page.get_by_role("button", name="+ CISA KEV").click()
        page.wait_for_timeout(150)

        canvas_box = page.locator("canvas[aria-label*='Semantic Vector Atlas']").bounding_box()
        assert canvas_box is not None and canvas_box["width"] > 400
        pt_coords = page.evaluate(
            """async () => {
                const res = await fetch('/api/semantic-map?include_lateral=1&include_kev=1');
                const data = await res.json();
                const hit = data.points.find(pt => pt[7] === 0 && pt[0] === 341876) || data.points.find(pt => pt[7] === 0);
                return { id: hit[0], x: hit[1], y: hit[2] };
            }"""
        )
        w, h = canvas_box["width"], canvas_box["height"]
        sy0 = max(120.0, (h - 96.0) * 0.45)
        sx0 = max(sy0, min(sy0 * 1.48, (w - 110.0) * 0.44))
        click_x = canvas_box["x"] + w * 0.5 + float(pt_coords["x"]) * sx0
        click_y = canvas_box["y"] + h * 0.5 - float(pt_coords["y"]) * sy0

        page.mouse.move(click_x, click_y)
        page.wait_for_timeout(150)
        page.mouse.click(click_x, click_y)
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        page.wait_for_timeout(500)
        rail_txt = page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        assert len(rail_txt.strip()) > 30
        assert len(neighbors_calls) >= 1, "Clicking H1 report dot did not trigger /api/semantic-neighbors/{id}!"
        _check_no_overflow(page, "1440x900 lens1 starburst+rail")

        page.get_by_role("button", name="+ CISA KEV").click()
        page.get_by_role("button", name="+ Lateral (11)").click()
        page.get_by_role("button", name="Beacons").click()
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0

        # ---- LENS 2: Optical Polar ([2]) + Click class -> 360-deg drill-down + rail margin + Esc step-out ----
        page.keyboard.press("2")
        polar_svg = page.locator("svg[aria-label*='Optical Polar']")
        polar_svg.wait_for(state="visible", timeout=20_000)
        page.get_by_text("18 Vulnerability Classes").first.wait_for(state="visible", timeout=20_000)
        _check_no_overflow(page, "1440x900 lens2 polar overview")

        acl_callout = polar_svg.locator("text", has_text="ACL").first
        acl_callout.click()
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        page.get_by_text("ALL 18 CLASSES").first.wait_for(state="visible", timeout=10_000)
        page.wait_for_timeout(250)
        _check_no_overflow(page, "1440x900 lens2 polar focused")

        polar_margin = page.evaluate(
            """() => {
                const svg = document.querySelector("svg[aria-label*='Optical Polar']");
                if (!svg) return { ok: false, reason: "no svg" };
                const sRect = svg.getBoundingClientRect();
                let worstRight = 0;
                let worstLeft = 99999;
                for (const t of svg.querySelectorAll("text")) {
                    const r = t.getBoundingClientRect();
                    if (r.width === 0) continue;
                    if (r.right > worstRight) worstRight = r.right;
                    if (r.left < worstLeft) worstLeft = r.left;
                }
                return {
                    ok: worstRight <= sRect.right - 4 && worstLeft >= sRect.left + 4,
                    svgLeft: sRect.left,
                    svgRight: sRect.right,
                    worstLeft,
                    worstRight,
                };
            }"""
        )
        assert polar_margin["ok"], f"Optical Polar text clipped/colliding rail border: {polar_margin}"

        page.mouse.move(10, 10)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        body_polar_out = page.inner_text("body")
        assert "18 Vulnerability Classes" in body_polar_out
        assert "Click any class arc to expand its weaknesses 360°" in body_polar_out

        # ---- LENS 3: Attack Chains ([3]) + Click node -> Ego network & Rail ----
        page.keyboard.press("3")
        chains_canvas = page.locator("canvas[aria-label*='Attack Chains']")
        chains_canvas.wait_for(state="visible", timeout=15_000)
        page.wait_for_timeout(400)
        _check_no_overflow(page, "1440x900 lens3 chains")

        cbox = chains_canvas.bounding_box()
        assert cbox is not None
        s0 = min(cbox["width"] / 780.0, cbox["height"] / 650.0)
        hit_node = False
        for rad in (225.0, 260.0, 195.0, 285.0):
            for deg in range(0, 360, 15):
                ang = math.radians(deg - 90)
                mx = cbox["x"] + cbox["width"] * 0.5 + math.cos(ang) * rad * s0
                my = cbox["y"] + cbox["height"] * 0.5 + math.sin(ang) * rad * s0
                page.mouse.move(mx, my)
                if page.locator("text=CLASS NODE").count() > 0:
                    page.mouse.click(mx, my)
                    hit_node = True
                    break
            if hit_node:
                break
        assert hit_node, "Could not hover/click a class node on Attack Chains canvas"
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        _check_no_overflow(page, "1440x900 lens3 chains rail")
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0

        # ---- LENS 4: Programs ([4]) + Filter + Click program -> Rail ----
        page.keyboard.press("4")
        page.wait_for_selector("[aria-label='Program Attack-Surface Squarified Treemap']", timeout=15_000)
        page.wait_for_selector("[aria-label='Program Attack-Surface Squarified Treemap'] button", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens4 programs")

        prog_input = page.locator("input[aria-label='Filter programs']")
        prog_input.fill("Shopify")
        page.wait_for_timeout(200)
        page.locator("[aria-label='Program Attack-Surface Squarified Treemap'] button", has_text="Shopify").first.click()
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        assert "Shopify" in page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        _check_no_overflow(page, "1440x900 lens4 programs rail")
        prog_input.fill("")
        prog_input.blur()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # ---- LENS 5: CVE Risk ([5]) + KEV Only + Click CVE -> Rail ----
        page.keyboard.press("5")
        cve_canvas = page.locator("canvas[aria-label*='CVE Publication Year']")
        cve_canvas.wait_for(state="visible", timeout=15_000)
        page.get_by_text("1,863").first.wait_for(state="visible", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens5 cves")

        kev_btn = page.get_by_role("button", name="KEV Only")
        kev_btn.click()
        assert kev_btn.get_attribute("aria-pressed") == "true"
        page.wait_for_timeout(200)

        cve_input = page.locator("input[aria-label='Filter CVEs']")
        cve_input.fill("CVE-2021-41773")
        page.wait_for_timeout(250)
        cve_box = cve_canvas.bounding_box()
        assert cve_box is not None
        cve_pt = page.evaluate(
            """async () => {
                const res = await fetch('/api/cve-matrix?limit=10000');
                const data = await res.json();
                const pt = data.points.find(r => r[0] === 'CVE-2021-41773');
                return pt ? { id: pt[0], year: pt[1], epss: pt[2] } : null;
            }"""
        )
        assert cve_pt is not None
        hval = 2166136261
        for ch in cve_pt["id"]:
            hval ^= ord(ch)
            hval = (hval * 16777619) & 0xFFFFFFFF
        jitter = (hval / 0xFFFFFFFF - 0.5) * 0.72
        dx = max(1999.0, min(2026.0, float(cve_pt["year"]))) + jitter
        dy = math.log10(max(0.001, min(1.0, float(cve_pt["epss"]) if float(cve_pt["epss"]) > 0 else 0.001)))
        pw = max(1.0, cve_box["width"] - 66.0 - 24.0)
        ph = max(1.0, cve_box["height"] - 24.0 - 72.0)
        sx = cve_box["x"] + 66.0 + ((dx - 1998.5) / (2026.8 - 1998.5)) * pw
        sy = cve_box["y"] + 24.0 + ((0.12 - dy) / (0.12 - (-3.05))) * ph

        page.mouse.move(sx, sy)
        page.wait_for_timeout(150)
        page.mouse.click(sx, sy)
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        cve_rail = page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        assert "CVE-2021-41773" in cve_rail and "CISA KEV" in cve_rail
        _check_no_overflow(page, "1440x900 lens5 cve rail")
        cve_input.fill("")
        cve_input.blur()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # ---- Keyboard Shortcuts: 1, F (Find modal) -> Esc, A (Analyst drawer) -> Esc ----
        page.keyboard.press("1")
        page.wait_for_timeout(200)
        assert page.locator("nav[aria-label='Command Deck Lenses'] button").nth(0).get_attribute("aria-pressed") == "true"

        page.keyboard.press("f")
        page.wait_for_timeout(200)
        assert page.locator("input[placeholder*='Search'], [role='dialog']").count() >= 1
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        page.keyboard.press("a")
        page.wait_for_timeout(200)
        assert page.get_by_role("button", name="Analyst A").get_attribute("aria-pressed") == "true"
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert page.get_by_role("button", name="Analyst A").get_attribute("aria-pressed") == "false"

        # ---- Responsive Viewport Check at 1024x768 across ALL 5 lenses ----
        page.set_viewport_size({"width": 1024, "height": 768})
        page.wait_for_timeout(250)
        for key, name in (("1", "semantic"), ("2", "polar"), ("3", "chains"), ("4", "programs"), ("5", "cves")):
            page.keyboard.press(key)
            page.wait_for_timeout(300)
            _check_no_overflow(page, f"1024x768 lens{key} {name}")

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)


@pytest.mark.full_corpus
def test_playwright_v03_deep_linking_enrich_theme_shortcuts_copy_and_hunt(live_server_url: str) -> None:
    """Verify full-corpus Command Deck deep-linking, /enrich, themes, shortcuts, copy, and /program/shopify hunt."""
    pw_mod = _require_playwright_and_dist()

    for path in ("/", "/api/v1/system/health"):
        r = httpx.get(f"{live_server_url}{path}", timeout=10.0)
        assert r.status_code == 200
        csp = r.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "script-src 'self'" in csp and "'unsafe-eval'" not in csp
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("referrer-policy") == "no-referrer"
        assert "geolocation=()" in r.headers.get("permissions-policy", "")

    seen_neighbors_341876: List[str] = []
    seen_hunt_calls: List[int] = []
    seen_enrich_calls: List[int] = []

    with pw_mod.sync_playwright() as p:
        browser = _launch_chromium(p)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        log = _attach_strict_monitors(page, live_server_url)

        def _on_resp(resp) -> None:
            if resp.url.startswith(live_server_url) and "/api/" in resp.url:
                if "/api/semantic-neighbors/341876" in resp.url and resp.status == 200:
                    seen_neighbors_341876.append(resp.url)
                if resp.url.endswith("/api/v1/hunt"):
                    seen_hunt_calls.append(resp.status)
                if "/api/v1/enrich" in resp.url:
                    seen_enrich_calls.append(resp.status)

        page.on("response", _on_resp)

        # 1) Bidirectional Command Deck deep-linking
        page.goto(f"{live_server_url}/?lens=semantic&report=341876", wait_until="networkidle", timeout=30_000)
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)
        rail = page.locator("aside[aria-label='Live Intelligence Rail']")
        rail.wait_for(state="visible", timeout=15_000)
        rail.get_by_text("341876").first.wait_for(state="visible", timeout=15_000)
        assert len(seen_neighbors_341876) >= 1

        page.goto(f"{live_server_url}/?lens=polar&class=SSRF", wait_until="networkidle", timeout=30_000)
        page.locator("svg[aria-label*='Optical Polar']").wait_for(state="visible", timeout=20_000)
        page.get_by_text("ALL 18 CLASSES").first.wait_for(state="visible", timeout=15_000)
        rail.wait_for(state="visible", timeout=15_000)
        assert "SSRF" in rail.inner_text().upper() or "SERVER-SIDE REQUEST FORGERY" in rail.inner_text().upper()

        page.goto(f"{live_server_url}/?lens=cves&cve=CVE-2024-3400", wait_until="networkidle", timeout=30_000)
        page.locator("canvas[aria-label*='CVE Publication Year']").wait_for(state="visible", timeout=15_000)
        rail.wait_for(state="visible", timeout=15_000)
        rail.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=15_000)

        # 2) /enrich Interactive Scanner Enricher
        page.goto(f"{live_server_url}/enrich", wait_until="networkidle", timeout=30_000)
        page.get_by_role("button", name="Load Sample Multi-Scanner Payload").click()
        page.get_by_text("P0 KEV").first.wait_for(state="visible", timeout=20_000)
        page.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=15_000)
        page.get_by_text("CVE-2021-41773").first.wait_for(state="visible", timeout=15_000)
        assert any(code == 200 for code in seen_enrich_calls)
        for label in ("P0 KEV", "P1 High", "P2 Med", "Nuclei Ready"):
            assert page.get_by_text(label).first.is_visible()
        for btn_name in ("Copy .md", "Download .md", "Download .csv", "Download .json", "Download .sarif"):
            assert page.get_by_role("button", name=btn_name).is_visible()

        # 3) Light / Dark Optical Theme Toggle + Persistence across reload
        assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
        page.get_by_role("button", name="Switch to light theme").click()
        page.wait_for_timeout(150)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
        assert page.evaluate("() => window.localStorage.getItem('boresight.opticalTheme')") == "light"
        page.reload(wait_until="networkidle", timeout=30_000)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
        page.get_by_role("button", name="Switch to dark theme").click()
        page.wait_for_timeout(150)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"

        # 4) `?` Keyboard Shortcuts Modal opens & closes cleanly
        page.keyboard.press("?")
        shortcuts_dlg = page.locator("div[role='dialog'][aria-label='Keyboard Shortcuts']")
        shortcuts_dlg.wait_for(state="visible", timeout=10_000)
        assert "COMMAND DECK LENSES" in shortcuts_dlg.inner_text().upper()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert shortcuts_dlg.count() == 0

        # 5) Global `F` opens FindModal on /browse (Sheet page)
        page.goto(f"{live_server_url}/browse", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(200)
        page.keyboard.press("f")
        find_input = page.locator("input[placeholder*='Search'], [role='dialog'] input").first
        find_input.wait_for(state="visible", timeout=10_000)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # 6) Copy button present on Writeup fenced code blocks
        page.goto(f"{live_server_url}/report/9999991", wait_until="networkidle", timeout=30_000)
        copy_btn = page.locator("button[aria-label='Copy code block']").first
        copy_btn.wait_for(state="visible", timeout=10_000)
        assert copy_btn.inner_text().strip().upper() == "COPY"

        # 7) /program/shopify Hunt Dossier button calls live POST /api/v1/hunt
        page.goto(f"{live_server_url}/program/shopify", wait_until="networkidle", timeout=30_000)
        hunt_btn = page.get_by_role("button", name="Generate Target Hunt Dossier")
        hunt_btn.wait_for(state="visible", timeout=15_000)
        with page.expect_response(lambda r: r.url.endswith("/api/v1/hunt") and r.status == 200, timeout=30_000):
            hunt_btn.click()
        page.get_by_text("TARGET HUNT DOSSIER ·").first.wait_for(state="visible", timeout=20_000)
        assert 200 in seen_hunt_calls
        for btn_name in ("Copy .md", "Download .md", "Download .json"):
            assert page.get_by_role("button", name=btn_name).first.is_visible()

        _collect_csp_violations(page, log)
        browser.close()

    _assert_clean_monitors(log)
