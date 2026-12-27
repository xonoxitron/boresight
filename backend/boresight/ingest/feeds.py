"""Supplementary offline offensive-security intelligence feeds for Boresight.

- PayloadsAllTheThings (MIT) -> `techniques` (incremental `source_key` upsert, preserves vectors)
- Sparse 7-dir `nuclei-templates` (MIT) + CISA KEV + FIRST EPSS
  -> `cves` (+ `cves_fts`), `cve_info` (+ `cve_info_fts`), `cve_map` (~433k rows)
- Optional non-CVE Nuclei templates (`exposures`, `misconfiguration`, `default-logins`, `takeovers`,
  `exposed-panels`, `technologies`) -> `techniques` (`source='Nuclei-Checks'`)
- Modular CVEProject `cvelistV5` ingestor -> backfills `cve_info` + `cve_map.month` (1..12) + `cves`
- Modular OSV.dev bulk ecosystem ingestor -> `osv_advisories` (PyPI, npm, Go, Maven, crates.io, Debian, Alpine)
- ProjectDiscovery Chaos public dataset -> `data/subdomains/<handle>.txt.gz` (<= 40 MiB) + `program_assets`
- Hardened program logos -> `data/logos/<slug>.<ext>` (HTTPS + host allowlist + 2 MiB stream cap + SVG XSS guard)
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import math
import re
import tempfile
import time
import urllib.parse
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence

import defusedxml.ElementTree as DET
import httpx
import yaml

from ._db import (
    DEFAULT_DB_PATH,
    DEFAULT_LOGOS_DIR,
    DEFAULT_SUBDOMAINS_DIR,
    USER_AGENT,
    connect_db,
    ensure_ingest_schema,
    is_git_repo_unchanged,
    read_gzip_bounded,
    read_zip_member_bounded,
    resilient_http_get,
    run_safe_git,
    save_git_head,
    save_http_cache_headers,
    set_meta,
    sync_entity_links_for_source,
    sync_techniques_source,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
    validate_global_host,
)
from .indexer import classify_technique

PATT_REPO = "https://github.com/swisskyrepo/PayloadsAllTheThings"
NUCLEI_REPO = "https://github.com/projectdiscovery/nuclei-templates"
CVELIST_V5_REPO = "https://github.com/CVEProject/cvelistV5"
NUCLEI_CVE_DIRS = (
    "http/cves",
    "network/cves",
    "javascript/cves",
    "code/cves",
    "headless/cves",
    "dast/cves",
    "websocket/cves",
)
NUCLEI_NON_CVE_DIRS = (
    "http/exposures",
    "http/misconfiguration",
    "http/default-logins",
    "http/takeovers",
    "http/exposed-panels",
    "http/technologies",
)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CHAOS_BASE = "https://chaos-data.projectdiscovery.io"
OSV_GCS_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
DEFAULT_OSV_ECOSYSTEMS: tuple[str, ...] = (
    "PyPI",
    "npm",
    "Go",
    "Maven",
    "crates.io",
    "Debian",
    "Alpine",
)

MAX_LOGO_BYTES = 2 * 1024 * 1024  # 2 MiB hard streaming cap for program logos
MAX_CHAOS_UNCOMPRESSED_BYTES = 128 * 1024 * 1024  # 128 MiB per-zip safety guard
MAX_EPSS_UNCOMPRESSED_BYTES = 128 * 1024 * 1024  # 128 MiB gzip bomb guard for EPSS CSV
MAX_OSV_ENTRY_BYTES = 16 * 1024 * 1024  # 16 MiB per OSV advisory JSON
MAX_OSV_ARCHIVE_BYTES = 512 * 1024 * 1024  # 512 MiB cumulative cap per OSV zip
MAX_CVELIST_ENTRY_BYTES = 16 * 1024 * 1024  # 16 MiB per CVE JSON record
MAX_CVELIST_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB cumulative cap for cvelistV5 zip
MAX_SVG_NODES = 5000
MAX_SVG_DEPTH = 32

ALLOWED_LOGO_HOST_EXACT: frozenset[str] = frozenset(
    {
        "profile-photos.hackerone-user-content.com",
        "hackerone-us-west-2-production-attachments.s3.us-west-2.amazonaws.com",
        "hackerone-us-west-2-production-attachments.s3-us-west-2.amazonaws.com",
        "cdn.hackerone.com",
        "hackerone.com",
        "www.hackerone.com",
        "raw.githubusercontent.com",
        "avatars.githubusercontent.com",
    }
)
ALLOWED_LOGO_HOST_SUFFIXES: tuple[str, ...] = (
    ".hackerone-user-content.com",
    ".hackerone.com",
    ".githubusercontent.com",
)

_SVG_ALLOWED_NS: frozenset[str] = frozenset({"", "http://www.w3.org/2000/svg"})
_SVG_ALLOWED_ELEMENTS: frozenset[str] = frozenset(
    {
        "svg",
        "g",
        "path",
        "circle",
        "ellipse",
        "rect",
        "line",
        "polyline",
        "polygon",
        "defs",
        "lineargradient",
        "radialgradient",
        "stop",
        "clippath",
        "mask",
        "title",
        "desc",
        "symbol",
        "text",
        "tspan",
    }
)
_SVG_ALLOWED_ATTRS: frozenset[str] = frozenset(
    {
        "id",
        "class",
        "viewbox",
        "width",
        "height",
        "x",
        "y",
        "x1",
        "y1",
        "x2",
        "y2",
        "cx",
        "cy",
        "r",
        "rx",
        "ry",
        "d",
        "points",
        "fill",
        "fill-opacity",
        "fill-rule",
        "stroke",
        "stroke-width",
        "stroke-opacity",
        "stroke-linecap",
        "stroke-linejoin",
        "stroke-dasharray",
        "stroke-dashoffset",
        "stroke-miterlimit",
        "opacity",
        "transform",
        "offset",
        "stop-color",
        "stop-opacity",
        "gradientunits",
        "gradienttransform",
        "spreadmethod",
        "clip-path",
        "clip-rule",
        "mask",
        "preserveaspectratio",
        "version",
        "baseprofile",
        "role",
        "aria-label",
        "aria-hidden",
        "focusable",
        "dx",
        "dy",
        "font-family",
        "font-size",
        "font-weight",
        "text-anchor",
        "dominant-baseline",
        "xml:space",
    }
)
_SVG_UNSAFE_VAL_RE = re.compile(
    r"(?:javascript|vbscript|livescript|data|http|https)\s*:|"
    r"//|"
    r"expression\s*\(|"
    r"@import|"
    r"url\s*\(\s*['\"]?\s*(?!#)",
    re.I,
)

# Exact topic -> class_id mapping from HexBrainAI scripts/ingest.mjs
TOPIC_CLASS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"xss|dom clobber|css injection|tabnabbing", re.I), "XSS"),
    (re.compile(r"server side request|dns rebinding", re.I), "SSRF"),
    (re.compile(r"cross-site request forgery", re.I), "CSRF"),
    (re.compile(r"sql|nosql|orm leak", re.I), "SQLI"),
    (re.compile(r"direct object|mass assignment", re.I), "IDOR"),
    (
        re.compile(
            r"command injection|template injection|deserialization|upload|java rmi|"
            r"server side include|latex|xslt|csv injection|prompt injection",
            re.I,
        ),
        "RCE",
    ),
    (re.compile(r"traversal|file inclusion|zip slip", re.I), "TRAV"),
    (re.compile(r"account takeover|oauth|saml|json web token|brute force", re.I), "AUTH"),
    (re.compile(r"open redirect", re.I), "REDIR"),
    (re.compile(r"business logic|race condition", re.I), "LOGIC"),
    (re.compile(r"denial of service|regular expression", re.I), "DOS"),
    (re.compile(r"crlf|smuggling|xxe|ldap|xpath|graphql|parameter pollution|web sockets", re.I), "INJ"),
    (re.compile(r"randomness|type juggling", re.I), "CRYPTO"),
    (
        re.compile(
            r"cors|clickjacking|cache|reverse proxy|virtual hosts|source code management|"
            r"management interface|dependency confusion|api key",
            re.I,
        ),
        "CONF",
    ),
]

_SKIP_LEAF_RE = re.compile(r"^(?:references|labs|summary|table of contents)$", re.I)
_FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
_MD_HDR_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*$")
_CVE_HEAD_RE = re.compile(r"^id:\s*CVE-\d{4}-\d+", re.I | re.M)
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d+$")
_CWE_ID_RE = re.compile(r"\bCWE-(\d+)\b", re.I)
_HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}$")
_H1_PROG_RE = re.compile(r"hackerone\.com/([\w-]+)", re.I)
_CHAOS_ZIP_RE = re.compile(r"^https://chaos-data\.projectdiscovery\.io/[\w.-]+\.zip$")
_ISO_MONTH_RE = re.compile(r"^\d{4}-(\d{2})")


def _short(val: Any, limit: int) -> str:
    txt = re.sub(r"\s+", " ", str(val if val is not None else "")).strip()
    return (txt[: limit - 1] + "...") if len(txt) > limit else txt


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _one(val: Any) -> str | None:
    if isinstance(val, list):
        val = val[0] if val else None
    if val is None:
        return None
    s = str(val).strip()
    return s or None


def _month_from_iso(date_str: str | None) -> int:
    if not date_str:
        return 0
    m = _ISO_MONTH_RE.match(str(date_str).strip())
    if not m:
        return 0
    mo = int(m.group(1))
    return mo if 1 <= mo <= 12 else 0


# ---------------------------------------------------------------------------
# 1. PayloadsAllTheThings (MIT) - Incremental `source_key` + git ls-remote
# ---------------------------------------------------------------------------
def ingest_payloads(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    source_dir: Path | str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Shallow-clone PayloadsAllTheThings, incrementally upsert into `techniques`, and clean up."""
    conn = connect_db(db_path, init_schema=True)
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        remote_sha: str | None = None
        if source_dir is None:
            unchanged, remote_sha = is_git_repo_unchanged(
                conn,
                "payloads",
                PATT_REPO,
                require_rows_sql="SELECT COUNT(*) FROM techniques WHERE source = 'PayloadsAllTheThings'",
                force=force,
            )
            if unchanged:
                cur_n = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM techniques WHERE source = 'PayloadsAllTheThings'"
                    ).fetchone()[0]
                )
                cur_t = int(
                    conn.execute(
                        "SELECT COUNT(DISTINCT topic) FROM techniques WHERE source = 'PayloadsAllTheThings'"
                    ).fetchone()[0]
                )
                return {
                    "passages": cur_n,
                    "topics": cur_t,
                    "not_modified": True,
                    "git_sha": remote_sha,
                }

        tmp_ctx = tempfile.TemporaryDirectory(prefix="boresight-patt-") if source_dir is None else None
        work_dir = Path(source_dir) if source_dir is not None else Path(tmp_ctx.name)  # type: ignore[union-attr]

        with track_fetch_run(conn, "payloads", config={"repo": PATT_REPO, "git_sha": remote_sha}) as run:
            if tmp_ctx is not None:
                run_safe_git(
                    ["clone", "--depth", "1", "--quiet", PATT_REPO + ".git", str(work_dir)],
                    timeout=300.0,
                    check=True,
                )

            rows: list[tuple[str, str, str | None, str, str, str]] = []
            topics: set[str] = set()

            for entry in sorted(work_dir.iterdir(), key=lambda p: p.name):
                if not entry.is_dir() or entry.name.startswith((".", "_")):
                    continue
                topic = entry.name
                topic_class_id: str | None = None
                for pat, cid in TOPIC_CLASS:
                    if pat.search(topic):
                        topic_class_id = cid
                        break

                for md_file in sorted(entry.rglob("*.md")):
                    rel = md_file.relative_to(work_dir).as_posix()
                    page_url = f"{PATT_REPO}/blob/master/" + "/".join(
                        urllib.parse.quote(seg, safe="") for seg in rel.split("/")
                    )
                    trail: list[str] = []
                    buf: list[str] = []
                    fence = False
                    anchor = ""

                    def flush(
                        cur_trail: list[str],
                        cur_anchor: str,
                        _rel: str = rel,
                        _md_stem: str = md_file.stem,
                        _page_url: str = page_url,
                        _topic: str = topic,
                        _topic_class_id: str | None = topic_class_id,
                    ) -> None:
                        nonlocal buf
                        text = "\n".join(buf).strip()
                        buf = []
                        leaf = cur_trail[-1] if cur_trail else ""
                        if len(text) < 40 or _SKIP_LEAF_RE.match(leaf):
                            return
                        non_empty = [t for t in cur_trail[1:] if t]
                        path_str = " > ".join(non_empty) or (
                            "Overview" if _rel.endswith("README.md") else _md_stem
                        )
                        url_full = f"{_page_url}#{cur_anchor}" if cur_anchor else _page_url
                        eff_cls = _topic_class_id or classify_technique(
                            _topic, path_str, text[:400], source="PayloadsAllTheThings"
                        )
                        for i in range(0, len(text), 6000):
                            rows.append(
                                ("PayloadsAllTheThings", _topic, eff_cls, path_str, text[i : i + 6000], url_full)
                            )
                        topics.add(_topic)

                    raw_text = md_file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
                    for line in raw_text.split("\n"):
                        if _FENCE_RE.match(line):
                            fence = not fence
                        hm = None if fence else _MD_HDR_RE.match(line)
                        if not hm:
                            buf.append(line)
                            continue
                        flush(trail, anchor)
                        lvl = len(hm.group(1))
                        hdr_clean = re.sub(r"[`*]", "", hm.group(2)).strip()
                        while len(trail) < lvl:
                            trail.append("")
                        trail = trail[:lvl]
                        trail[lvl - 1] = hdr_clean
                        anchor = re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", hm.group(2).lower()).strip())
                    flush(trail, anchor)

            sync_stats = sync_techniques_source(conn, "PayloadsAllTheThings", rows, run, batch_size=250)

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "payloads_at", utc_now_iso())
                save_git_head(conn, "payloads", remote_sha)
                if sync_stats["inserted"] or sync_stats["updated"] or sync_stats["deleted"]:
                    touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {
            "passages": len(rows),
            "topics": len(topics),
            "not_modified": False,
            "sync": sync_stats,
        }
    finally:
        conn.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ---------------------------------------------------------------------------
# 2. Sparse 7-Dir Nuclei CVEs + CISA KEV + FIRST EPSS
# ---------------------------------------------------------------------------
def _describe_check(doc: dict[str, Any]) -> str:
    """Port of HexBrainAI's describeCheck(doc): human-readable summary of a Nuclei template."""
    out: list[str] = []
    for proto in ("http", "requests", "network", "tcp", "javascript", "code", "headless", "dns", "ssl", "websocket"):
        blocks = doc.get(proto)
        if not isinstance(blocks, list):
            continue
        for block in blocks:
            if not isinstance(block, dict):
                continue
            sends: list[str] = []
            for raw in _as_list(block.get("raw")):
                first_line = str(raw).split("\n", 1)[0]
                first_line = re.sub(r" HTTP/[\d.]+$", "", first_line)
                sends.append(_short(first_line, 160))
            for p in _as_list(block.get("path")):
                method = block.get("method") or "GET"
                sends.append(f"{method} {_short(p, 150)}")
            if block.get("inputs"):
                hosts = ", ".join(str(x) for x in _as_list(block.get("host"))) or "the service port"
                sends.append(f"{proto} probe to {_short(hosts, 80)}")
            if sends:
                uniq = list(dict.fromkeys(sends))[:5]
                out.append("Send: " + " ; ".join(uniq))

            tests: list[str] = []
            for m in _as_list(block.get("matchers")):
                if not isinstance(m, dict):
                    continue
                part = m.get("part")
                where = f" in {part}" if part and part != "body" else ""
                neg = "not " if m.get("negative") else ""
                mtype = m.get("type")
                if mtype == "status":
                    st = " or ".join(str(s) for s in _as_list(m.get("status")))
                    tests.append(f"{neg}status {st}")
                elif mtype == "word":
                    joiner = " and " if m.get("condition") == "and" else " or "
                    words = joiner.join(json.dumps(_short(w, 60)) for w in _as_list(m.get("words"))[:4])
                    tests.append(f"{neg}contains{where} {words}")
                elif mtype == "regex":
                    rx = _as_list(m.get("regex"))
                    first_rx = _short(rx[0], 80) if rx else ""
                    tests.append(f"{neg}matches{where} /{first_rx}/")
                elif mtype == "dsl":
                    joiner = " and " if m.get("condition") == "and" else " or "
                    dsl = joiner.join(str(x) for x in _as_list(m.get("dsl")))
                    tests.append(f"{neg}{_short(dsl, 200)}")
                elif mtype:
                    tests.append(str(mtype))
            if tests:
                cond = " AND " if block.get("matchers-condition") == "and" else " OR "
                out.append("Positive when: " + cond.join(tests))
    return "\n".join(out)[:2500]


def _classify_nuclei_category(category: str, tags: str, name: str) -> str:
    hay = f"{category} {tags} {name}".lower()
    if any(k in hay for k in ("default-login", "auth", "login", "jwt", "oauth")):
        return "AUTH"
    if any(k in hay for k in ("takeover", "cors", "misconfig", "header", "exposure", "panel", "tech")):
        return "CONF"
    if any(k in hay for k in ("sqli", "sql")):
        return "SQLI"
    if any(k in hay for k in ("xss",)):
        return "XSS"
    if any(k in hay for k in ("ssrf",)):
        return "SSRF"
    if any(k in hay for k in ("lfi", "traversal")):
        return "TRAV"
    if any(k in hay for k in ("rce", "command", "upload")):
        return "RCE"
    return "INFO" if "exposure" in hay else "CONF"


def ingest_nuclei_checks(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    nuclei_dir: Path | str | None = None,
    max_rows: int = 3500,
    force: bool = False,
) -> dict[str, Any]:
    """Ingest non-CVE Nuclei templates (exposures, misconfigs, default-logins, takeovers, panels, tech)."""
    conn = connect_db(db_path, init_schema=True)
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        remote_sha: str | None = None
        if nuclei_dir is None:
            unchanged, remote_sha = is_git_repo_unchanged(
                conn,
                "nuclei_checks",
                NUCLEI_REPO,
                require_rows_sql="SELECT COUNT(*) FROM techniques WHERE source = 'Nuclei-Checks'",
                force=force,
            )
            if unchanged:
                cnt = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM techniques WHERE source = 'Nuclei-Checks'"
                    ).fetchone()[0]
                )
                return {"rows": cnt, "not_modified": True, "git_sha": remote_sha}

        tmp_ctx = tempfile.TemporaryDirectory(prefix="boresight-nuclei-checks-") if nuclei_dir is None else None
        work_dir = Path(nuclei_dir) if nuclei_dir is not None else Path(tmp_ctx.name)  # type: ignore[union-attr]

        with track_fetch_run(
            conn,
            "nuclei_checks",
            config={"sparse_dirs": list(NUCLEI_NON_CVE_DIRS), "max_rows": max_rows},
        ) as run:
            if tmp_ctx is not None:
                run_safe_git(
                    [
                        "clone",
                        "--depth",
                        "1",
                        "--filter=blob:none",
                        "--sparse",
                        "--quiet",
                        NUCLEI_REPO + ".git",
                        str(work_dir),
                    ],
                    timeout=300.0,
                    check=True,
                )
                run_safe_git(
                    ["-C", str(work_dir), "sparse-checkout", "set", *NUCLEI_NON_CVE_DIRS],
                    timeout=300.0,
                    check=True,
                )

            sev_rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
            candidates: list[tuple[int, tuple[str, str, str | None, str, str, str]]] = []
            yaml_files = sorted(
                p
                for p in work_dir.rglob("*")
                if p.is_file() and p.suffix.lower() in (".yaml", ".yml") and "/.git/" not in p.as_posix()
            )
            for yf in yaml_files:
                raw = yf.read_text(encoding="utf-8", errors="replace")
                if _CVE_HEAD_RE.search(raw[:400]):
                    continue
                try:
                    doc = yaml.safe_load(raw)
                except Exception:
                    continue
                if not isinstance(doc, dict) or not doc.get("id"):
                    continue
                tid = str(doc["id"]).strip()
                info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                name = _short(info.get("name") or tid, 200)
                sev = str(info.get("severity") or "info").strip().lower()
                desc = _short(info.get("description") or "", 1000)
                tags_raw = info.get("tags")
                tags = (
                    tags_raw.strip()
                    if isinstance(tags_raw, str)
                    else ",".join(str(x).strip() for x in _as_list(tags_raw) if x)
                )
                rel = yf.relative_to(work_dir).as_posix()
                parts = rel.split("/")
                category = parts[1] if len(parts) > 1 else parts[0]
                check_desc = _describe_check(doc)
                lines = [
                    f"# Nuclei [{sev.upper()}]: {tid} - {name}",
                    f"Category: {category}" + (f" | Tags: {tags}" if tags else ""),
                ]
                if desc:
                    lines.append(desc)
                if check_desc:
                    lines.append("## Detection Check\n" + check_desc[:1200])
                body = "\n\n".join(lines)[:2500]
                if len(body) < 60:
                    continue
                topic = f"Nuclei / {category.replace('-', ' ').title()}"
                cls = (
                    classify_technique(topic, f"{tid}: {name} {tags}", body[:400], source="Nuclei-Checks")
                    or _classify_nuclei_category(category, tags, name)
                )
                url = f"{NUCLEI_REPO}/blob/main/" + "/".join(urllib.parse.quote(s, safe="") for s in parts)
                candidates.append(
                    (
                        sev_rank.get(sev, 0),
                        ("Nuclei-Checks", topic, cls, f"{tid}: {name}", body, url),
                    )
                )

            candidates.sort(key=lambda x: (-x[0], x[1][1], x[1][3]))
            rows = [r for _, r in candidates[:max_rows]]
            sync_stats = sync_techniques_source(conn, "Nuclei-Checks", rows, run, batch_size=250)

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "nuclei_checks_at", utc_now_iso())
                save_git_head(conn, "nuclei_checks", remote_sha)
                if sync_stats["inserted"] or sync_stats["updated"] or sync_stats["deleted"]:
                    touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {"rows": len(rows), "not_modified": False, "sync": sync_stats}
    finally:
        conn.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def ingest_cves(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    nuclei_dir: Path | str | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Ingest sparse 7-dir Nuclei CVE templates + CISA KEV + FIRST EPSS -> `cves`, `cve_info`, `cve_map`."""
    conn = connect_db(db_path, init_schema=True)
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    any_mutated = False
    try:
        ensure_ingest_schema(conn)

        # ---- Stage A: Sparse Nuclei CVE templates ----
        nuclei_rows: list[tuple[Any, ...]] = []
        bad_yaml = 0
        nuclei_skipped = False
        remote_sha: str | None = None

        if nuclei_dir is None:
            unchanged, remote_sha = is_git_repo_unchanged(
                conn,
                "nuclei_cves",
                NUCLEI_REPO,
                require_rows_sql="SELECT COUNT(*) FROM cves WHERE template IS NOT NULL",
                force=force,
            )
            if unchanged:
                nuclei_skipped = True

        if not nuclei_skipped:
            tmp_ctx = tempfile.TemporaryDirectory(prefix="boresight-nuclei-") if nuclei_dir is None else None
            work_dir = Path(nuclei_dir) if nuclei_dir is not None else Path(tmp_ctx.name)  # type: ignore[union-attr]

            with track_fetch_run(conn, "nuclei_cves", config={"sparse_dirs": list(NUCLEI_CVE_DIRS)}) as nrun:
                if tmp_ctx is not None:
                    run_safe_git(
                        [
                            "clone",
                            "--depth",
                            "1",
                            "--filter=blob:none",
                            "--sparse",
                            "--quiet",
                            NUCLEI_REPO + ".git",
                            str(work_dir),
                        ],
                        timeout=300.0,
                        check=True,
                    )
                    run_safe_git(
                        ["-C", str(work_dir), "sparse-checkout", "set", *NUCLEI_CVE_DIRS],
                        timeout=300.0,
                        check=True,
                    )

                yaml_files = sorted(
                    p
                    for p in work_dir.rglob("*")
                    if p.is_file() and p.suffix.lower() in (".yaml", ".yml") and "/.git/" not in p.as_posix()
                )
                seen_cves: dict[str, tuple[Any, ...]] = {}
                for yf in yaml_files:
                    raw = yf.read_text(encoding="utf-8", errors="replace")
                    if not _CVE_HEAD_RE.search(raw[:400]):
                        continue
                    try:
                        doc = yaml.safe_load(raw)
                    except Exception:
                        bad_yaml += 1
                        continue
                    if not isinstance(doc, dict):
                        bad_yaml += 1
                        continue
                    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
                    cl = info.get("classification") if isinstance(info.get("classification"), dict) else {}
                    meta = info.get("metadata") if isinstance(info.get("metadata"), dict) else {}

                    cand_ids = _as_list(cl.get("cve-id") or doc.get("id"))
                    cve_id = str(cand_ids[0]).strip().upper() if cand_ids else ""
                    if not _CVE_ID_RE.match(cve_id):
                        continue

                    rel = yf.relative_to(work_dir).as_posix()
                    cvss_val = cl.get("cvss-score")
                    try:
                        cvss = float(cvss_val) if cvss_val is not None and str(cvss_val).strip() != "" else None
                    except (TypeError, ValueError):
                        cvss = None
                    cwe_list = [str(x).strip() for x in _as_list(cl.get("cwe-id")) if x]
                    tags_raw = info.get("tags")
                    if isinstance(tags_raw, str):
                        tags = tags_raw.strip() or None
                    else:
                        tags = ",".join(str(x).strip() for x in _as_list(tags_raw) if x) or None
                    refs = [str(x).strip() for x in _as_list(info.get("reference")) if x][:12]
                    tpl_clean = re.sub(r"\n# digest:.*$", "", raw, flags=re.S)[:30000]

                    sev = str(info.get("severity") or "").strip().lower() or None
                    seen_cves[cve_id] = (
                        cve_id,
                        _short(info.get("name"), 300) or None,
                        sev,
                        _short(info.get("description"), 3000) or None,
                        _short(info.get("impact"), 1000) or None,
                        _short(info.get("remediation"), 1000) or None,
                        _one(meta.get("vendor")),
                        _one(meta.get("product")),
                        _one(cl.get("cpe")),
                        cvss,
                        ", ".join(cwe_list) or None,
                        tags,
                        1 if meta.get("verified") else 0,
                        rel.split("/")[0],
                        json.dumps(refs),
                        rel,
                        tpl_clean,
                        _describe_check(doc) or None,
                    )

                nuclei_rows = list(seen_cves.values())
                upsert_cve_sql = """
                    INSERT INTO cves (
                        id, name, severity, description, impact, remediation, vendor, product, cpe,
                        cvss, cwe, tags, verified, protocol, refs, template_path, template, check_summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name          = excluded.name,
                        severity      = excluded.severity,
                        description   = excluded.description,
                        impact        = excluded.impact,
                        remediation   = excluded.remediation,
                        vendor        = excluded.vendor,
                        product       = excluded.product,
                        cpe           = excluded.cpe,
                        cvss          = excluded.cvss,
                        cwe           = excluded.cwe,
                        tags          = excluded.tags,
                        verified      = excluded.verified,
                        protocol      = excluded.protocol,
                        refs          = excluded.refs,
                        template_path = excluded.template_path,
                        template      = excluded.template,
                        check_summary = excluded.check_summary
                """
                for start in range(0, len(nuclei_rows), 250):
                    batch = nuclei_rows[start : start + 250]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(upsert_cve_sql, batch)
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    nrun.items_attempted += len(batch)
                    nrun.items_succeeded += len(batch)
                    nrun.flush()
                nrun.items_failed = bad_yaml
                save_git_head(conn, "nuclei_cves", remote_sha)
                any_mutated = True

        # ---- Stage B: CISA KEV ----
        kev_total = 0
        kev_added_new = 0
        kev_not_modified = False
        has_kev_rows = int(conn.execute("SELECT COUNT(*) FROM cves WHERE kev = 1").fetchone()[0]) > 0
        with track_fetch_run(conn, "cisa_kev", config={"url": KEV_URL}) as krun:
            with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                resp, not_mod = resilient_http_get(
                    client,
                    KEV_URL,
                    conn=conn,
                    cache_key="cisa_kev",
                    use_cache=(not force) and has_kev_rows,
                    timeout=30.0,
                )
            if not_mod or resp is None:
                kev_not_modified = True
            else:
                vulns = resp.json().get("vulnerabilities") or []
                kev_total = len(vulns)
                upsert_kev_sql = """
                    INSERT INTO cves (
                        id, name, description, vendor, product, cwe, kev, kev_added, kev_ransomware, kev_action, refs
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        kev            = 1,
                        kev_added      = excluded.kev_added,
                        kev_ransomware = excluded.kev_ransomware,
                        kev_action     = excluded.kev_action,
                        name           = COALESCE(cves.name, excluded.name),
                        description    = COALESCE(cves.description, excluded.description),
                        vendor         = COALESCE(cves.vendor, excluded.vendor),
                        product        = COALESCE(cves.product, excluded.product),
                        cwe            = COALESCE(cves.cwe, excluded.cwe)
                """
                existing_ids = {r[0] for r in conn.execute("SELECT id FROM cves").fetchall()}
                kev_batch: list[tuple[Any, ...]] = []
                for k in vulns:
                    cid = str(k.get("cveID") or "").strip().upper()
                    if not _CVE_ID_RE.match(cid):
                        continue
                    if cid not in existing_ids:
                        kev_added_new += 1
                    ransom = 1 if re.search(r"known", str(k.get("knownRansomwareCampaignUse") or ""), re.I) else 0
                    cwes = ", ".join(str(x).strip() for x in _as_list(k.get("cwes")) if x) or None
                    kev_batch.append(
                        (
                            cid,
                            _short(k.get("vulnerabilityName"), 300) or None,
                            _short(k.get("shortDescription"), 3000) or None,
                            str(k.get("vendorProject") or "").strip().lower() or None,
                            str(k.get("product") or "").strip().lower() or None,
                            cwes,
                            k.get("dateAdded"),
                            ransom,
                            k.get("requiredAction"),
                            json.dumps([f"https://nvd.nist.gov/vuln/detail/{cid}"]),
                        )
                    )

                for start in range(0, len(kev_batch), 250):
                    chunk = kev_batch[start : start + 250]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(upsert_kev_sql, chunk)
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    krun.items_attempted += len(chunk)
                    krun.items_succeeded += len(chunk)
                    krun.flush()
                save_http_cache_headers(conn, "cisa_kev", resp)
                any_mutated = True

        # Mirror cves headlines/products into cve_info so cve_info_fts works immediately offline
        if any_mutated:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO cve_info (id, title, cvss, product, kev, published)
                    SELECT id, name, cvss,
                           CASE WHEN vendor IS NOT NULL AND product IS NOT NULL THEN vendor || ' ' || product
                                ELSE COALESCE(product, vendor) END,
                           kev,
                           kev_added
                    FROM cves
                    WHERE 1 = 1
                    ON CONFLICT(id) DO UPDATE SET
                        title   = COALESCE(cve_info.title, excluded.title),
                        cvss    = COALESCE(cve_info.cvss, excluded.cvss),
                        product = COALESCE(cve_info.product, excluded.product),
                        kev     = MAX(cve_info.kev, excluded.kev)
                    """
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        # ---- Stage C: FIRST EPSS + cve_map (~433k CVEs) ----
        epss_scored = 0
        cve_map_total = 0
        epss_not_modified = False
        has_map_rows = int(conn.execute("SELECT COUNT(*) FROM cve_map").fetchone()[0]) > 0
        with track_fetch_run(conn, "epss", config={"url": EPSS_URL}) as erun:
            with httpx.Client(timeout=45.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                resp, not_mod = resilient_http_get(
                    client,
                    EPSS_URL,
                    conn=conn,
                    cache_key="first_epss",
                    use_cache=(not force) and has_map_rows and not any_mutated,
                    timeout=45.0,
                )
            if not_mod or resp is None:
                epss_not_modified = True
                cve_map_total = int(conn.execute("SELECT COUNT(*) FROM cve_map").fetchone()[0])
            else:
                csv_text = read_gzip_bounded(resp.content, max_bytes=MAX_EPSS_UNCOMPRESSED_BYTES).decode(
                    "utf-8", errors="replace"
                )

                have_state: dict[str, int] = {
                    r[0]: (0 if r[1] else (1 if r[2] else -1))
                    for r in conn.execute("SELECT id, kev, (template IS NOT NULL) AS chk FROM cves").fetchall()
                }
                # Preserve existing known publication months from cve_map & cve_info.published!
                known_months: dict[str, int] = {
                    str(r[0]): int(r[1])
                    for r in conn.execute("SELECT id, month FROM cve_map WHERE month > 0").fetchall()
                }
                for r in conn.execute("SELECT id, published FROM cve_info WHERE published IS NOT NULL").fetchall():
                    cid_m = str(r[0])
                    if cid_m not in known_months:
                        mo = _month_from_iso(str(r[1]))
                        if mo > 0:
                            known_months[cid_m] = mo

                epss_updates: list[tuple[float, float, str]] = []
                every: dict[str, float | None] = {}

                for line in csv_text.split("\n"):
                    if not line or line.startswith("#") or line.startswith("cve,"):
                        continue
                    parts = line.split(",")
                    if len(parts) < 3:
                        continue
                    cid = parts[0].strip().upper()
                    if not _CVE_ID_RE.match(cid):
                        continue
                    try:
                        e_val = float(parts[1])
                        p_val = float(parts[2])
                    except ValueError:
                        continue
                    every[cid] = e_val
                    if cid in have_state:
                        epss_updates.append((e_val, p_val, cid))

                for cid in have_state:
                    every.setdefault(cid, None)

                for start in range(0, len(epss_updates), 500):
                    chunk = epss_updates[start : start + 500]
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany("UPDATE cves SET epss = ?, epss_pct = ? WHERE id = ?", chunk)
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    epss_scored += len(chunk)

                # Build cve_map rows partitioned by (year, band) sorted by epss DESC, id ASC
                groups: dict[tuple[int, int], list[tuple[str, float | None]]] = defaultdict(list)
                for cid, e_val in every.items():
                    st = have_state.get(cid, -1)
                    if st in (0, 1):
                        band = st
                    elif e_val is not None and e_val >= 0.1:
                        band = 2
                    elif e_val is not None and e_val >= 0.01:
                        band = 3
                    else:
                        band = 4
                    year = int(cid.split("-")[1])
                    groups[(year, band)].append((cid, e_val))

                map_rows: list[tuple[str, int, int, int, float | None, int]] = []
                for (year, band), items in groups.items():
                    items.sort(key=lambda x: (-(x[1] or 0.0), x[0]))
                    for pos, (cid, e_val) in enumerate(items):
                        map_rows.append((cid, year, band, pos, e_val, known_months.get(cid, 0)))

                # Load into a private TEMP staging table, then swap `cve_map` atomically in ONE
                # transaction so concurrent readers NEVER see an empty or partial `cve_map`!
                conn.execute("DROP TABLE IF EXISTS temp._cve_map_stage")
                conn.execute(
                    """
                    CREATE TEMP TABLE _cve_map_stage (
                        id    TEXT PRIMARY KEY,
                        year  INTEGER NOT NULL,
                        band  INTEGER NOT NULL,
                        pos   INTEGER NOT NULL,
                        epss  REAL,
                        month INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                for start in range(0, len(map_rows), 25000):
                    chunk = map_rows[start : start + 25000]
                    conn.execute("BEGIN")
                    try:
                        conn.executemany(
                            "INSERT INTO temp._cve_map_stage (id, year, band, pos, epss, month) VALUES (?, ?, ?, ?, ?, ?)",
                            chunk,
                        )
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    erun.items_attempted += len(chunk)
                    erun.items_succeeded += len(chunk)
                    erun.flush()

                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("DELETE FROM cve_map")
                    conn.execute(
                        """
                        INSERT INTO cve_map (id, year, band, pos, epss, month)
                        SELECT id, year, band, pos, epss, month FROM temp._cve_map_stage
                        """
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                finally:
                    conn.execute("DROP TABLE IF EXISTS temp._cve_map_stage")

                cve_map_total = len(map_rows)
                save_http_cache_headers(conn, "first_epss", resp)
                any_mutated = True

        # Materialize cve -> cwe entity links
        cve_links: list[tuple[str, str, str, str, str, float]] = []
        for r in conn.execute("SELECT id, cwe FROM cves WHERE cwe IS NOT NULL AND cwe != ''").fetchall():
            cid = str(r["id"]).upper()
            for m in _CWE_ID_RE.findall(str(r["cwe"])):
                cve_links.append(("cve", cid, "has_cwe", "cwe", f"CWE-{m}", 1.0))
        links_count = sync_entity_links_for_source(conn, "cves", cve_links)

        if any_mutated:
            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "cves_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {
            "nuclei_cves": len(nuclei_rows),
            "nuclei_not_modified": nuclei_skipped,
            "nuclei_bad_yaml": bad_yaml,
            "cisa_kev_total": kev_total,
            "cisa_kev_not_modified": kev_not_modified,
            "cisa_kev_without_check": kev_added_new,
            "cves_epss_scored": epss_scored,
            "epss_not_modified": epss_not_modified,
            "cve_map_registered": cve_map_total,
            "entity_links_cves": links_count,
        }
    finally:
        conn.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ---------------------------------------------------------------------------
# 3. Modular CVEProject `cvelistV5` Ingestor -> `cve_info` + `cve_map.month`
# ---------------------------------------------------------------------------
def _parse_cvelist_v5_record(doc: dict[str, Any]) -> dict[str, Any] | None:
    meta = doc.get("cveMetadata")
    if not isinstance(meta, dict):
        return None
    cve_id = str(meta.get("cveId") or "").strip().upper()
    if not _CVE_ID_RE.match(cve_id):
        return None
    state = str(meta.get("state") or "").upper()
    if state == "REJECTED":
        return None

    published = str(meta.get("datePublished") or "")[:32] or None
    modified = str(meta.get("dateUpdated") or "")[:32] or None
    month = _month_from_iso(published)

    containers = doc.get("containers") if isinstance(doc.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}

    title = str(cna.get("title") or "").strip()
    if not title:
        for d in cna.get("descriptions") or []:
            if isinstance(d, dict) and str(d.get("lang") or "").lower().startswith("en") and d.get("value"):
                title = str(d["value"]).strip()
                break
    title = _short(title, 300) if title else None

    cvss: float | None = None
    metric_sources = list(cna.get("metrics") or [])
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict) and isinstance(adp.get("metrics"), list):
            metric_sources.extend(adp["metrics"])
    for m in metric_sources:
        if not isinstance(m, dict):
            continue
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            obj = m.get(key)
            if isinstance(obj, dict) and obj.get("baseScore") is not None:
                try:
                    cvss = float(obj["baseScore"])
                    break
                except (TypeError, ValueError):
                    pass
        if cvss is not None:
            break

    vendor: str | None = None
    product_name: str | None = None
    products_seen: list[str] = []
    fixed_versions: list[str] = []
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        v = str(aff.get("vendor") or "").strip()
        p = str(aff.get("product") or "").strip()
        if v.lower() in ("n/a", "unknown", ""):
            v = ""
        if p.lower() in ("n/a", "unknown", ""):
            p = ""
        if v and not vendor:
            vendor = v.lower()
        if p and not product_name:
            product_name = p.lower()
        label = f"{v} {p}".strip() if (v and p and v.lower() not in p.lower()) else (p or v)
        if label and label not in products_seen:
            products_seen.append(label)
        for ver in aff.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            status = str(ver.get("status") or "").lower()
            if status == "unaffected" and ver.get("version"):
                fv = str(ver["version"]).strip()
                if fv and fv not in fixed_versions:
                    fixed_versions.append(fv)
            for fk in ("lessThan", "lessThanOrEqual"):
                fv = str(ver.get(fk) or "").strip()
                if fv and fv not in fixed_versions:
                    fixed_versions.append(fv)

    cwes: list[str] = []
    prob_sources = list(cna.get("problemTypes") or [])
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict) and isinstance(adp.get("problemTypes"), list):
            prob_sources.extend(adp["problemTypes"])
    for pt in prob_sources:
        if not isinstance(pt, dict):
            continue
        for desc in pt.get("descriptions") or []:
            if not isinstance(desc, dict):
                continue
            raw_cwe = str(desc.get("cweId") or desc.get("description") or "")
            for num in _CWE_ID_RE.findall(raw_cwe):
                cid = f"CWE-{num}"
                if cid not in cwes:
                    cwes.append(cid)

    return {
        "id": cve_id,
        "title": title,
        "cvss": cvss,
        "vendor": vendor,
        "product": product_name,
        "product_display": _short(", ".join(products_seen[:3]), 180) or None,
        "fixed": _short(", ".join(fixed_versions[:5]), 160) or None,
        "published": published,
        "modified": modified,
        "month": month,
        "cwes": cwes,
    }


def _iter_cvelist_v5_records(source_path: Path, *, max_files: int | None = None) -> Iterable[dict[str, Any]]:
    count = 0
    if source_path.is_file() and source_path.suffix.lower() == ".zip":
        total_bytes = 0
        with zipfile.ZipFile(source_path, "r") as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                name = info.filename
                if info.is_dir() or not name.endswith(".json") or "/CVE-" not in f"/{name}":
                    continue
                rem = MAX_CVELIST_ARCHIVE_BYTES - total_bytes
                if rem <= 0:
                    raise ValueError("cvelistV5 zip exceeded cumulative decompressed safety cap")
                try:
                    raw = read_zip_member_bounded(
                        zf, info, max_entry_bytes=MAX_CVELIST_ENTRY_BYTES, remaining_total=rem
                    )
                except ValueError:
                    raise
                except Exception:
                    continue
                total_bytes += len(raw)
                try:
                    doc = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                if isinstance(doc, dict):
                    rec = _parse_cvelist_v5_record(doc)
                    if rec:
                        yield rec
                        count += 1
                        if max_files and count >= max_files:
                            return
        return

    for jf in sorted(source_path.rglob("CVE-*.json")):
        if not jf.is_file():
            continue
        try:
            doc = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if isinstance(doc, dict):
            rec = _parse_cvelist_v5_record(doc)
            if rec:
                yield rec
                count += 1
                if max_files and count >= max_files:
                    return


def ingest_cvelist_v5(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    source_dir: Path | str | None = None,
    years: Sequence[int] | None = None,
    max_files: int | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Ingest CVEProject `cvelistV5` (dir, .zip, or sparse git clone) into `cve_info`, `cve_map.month`, `cves`, `entity_links`."""
    conn = connect_db(db_path, init_schema=True)
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    try:
        ensure_ingest_schema(conn)
        remote_sha: str | None = None
        if source_dir is None:
            unchanged, remote_sha = is_git_repo_unchanged(
                conn,
                "cvelist_v5",
                CVELIST_V5_REPO,
                require_rows_sql="SELECT COUNT(*) FROM cve_map WHERE month > 0",
                force=force,
            )
            if unchanged:
                return {
                    "not_modified": True,
                    "git_sha": remote_sha,
                    "cve_info_total": int(conn.execute("SELECT COUNT(*) FROM cve_info").fetchone()[0]),
                }

        tmp_ctx = tempfile.TemporaryDirectory(prefix="boresight-cvelistv5-") if source_dir is None else None
        work_path = Path(source_dir) if source_dir is not None else Path(tmp_ctx.name)  # type: ignore[union-attr]

        with track_fetch_run(
            conn,
            "cvelist_v5",
            config={"source": str(source_dir or CVELIST_V5_REPO), "years": list(years) if years else None},
        ) as run:
            if tmp_ctx is not None:
                sparse_dirs = [f"cves/{int(y)}" for y in years] if years else ["cves"]
                run_safe_git(
                    [
                        "clone",
                        "--depth",
                        "1",
                        "--filter=blob:none",
                        "--sparse",
                        "--quiet",
                        CVELIST_V5_REPO + ".git",
                        str(work_path),
                    ],
                    timeout=600.0,
                    check=True,
                )
                run_safe_git(
                    ["-C", str(work_path), "sparse-checkout", "set", *sparse_dirs],
                    timeout=600.0,
                    check=True,
                )

            upsert_info_sql = """
                INSERT INTO cve_info (id, title, cvss, product, fixed, kev, published, modified)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    title     = COALESCE(excluded.title, cve_info.title),
                    cvss      = COALESCE(excluded.cvss, cve_info.cvss),
                    product   = COALESCE(excluded.product, cve_info.product),
                    fixed     = COALESCE(excluded.fixed, cve_info.fixed),
                    published = COALESCE(excluded.published, cve_info.published),
                    modified  = COALESCE(excluded.modified, cve_info.modified)
            """
            backfill_cves_sql = """
                UPDATE cves
                SET cvss    = COALESCE(cvss, ?),
                    vendor  = COALESCE(vendor, ?),
                    product = COALESCE(product, ?),
                    cwe     = COALESCE(cwe, ?)
                WHERE id = ?
            """
            update_month_sql = "UPDATE cve_map SET month = ? WHERE id = ? AND month != ?"

            info_batch: list[tuple[Any, ...]] = []
            month_batch: list[tuple[int, str, int]] = []
            backfill_batch: list[tuple[Any, ...]] = []
            cwe_links: list[tuple[str, str, str, str, str, float]] = []
            processed = 0
            months_updated = 0

            def _flush() -> None:
                nonlocal months_updated
                if not info_batch and not month_batch and not backfill_batch:
                    return
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if info_batch:
                        conn.executemany(upsert_info_sql, info_batch)
                    if backfill_batch:
                        conn.executemany(backfill_cves_sql, backfill_batch)
                    if month_batch:
                        cur = conn.executemany(update_month_sql, month_batch)
                        if cur.rowcount and cur.rowcount > 0:
                            months_updated += cur.rowcount
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                run.items_attempted += len(info_batch)
                run.items_succeeded += len(info_batch)
                if info_batch:
                    run.last_cursor = str(info_batch[-1][0])
                run.flush()
                info_batch.clear()
                month_batch.clear()
                backfill_batch.clear()

            for rec in _iter_cvelist_v5_records(work_path, max_files=max_files):
                cid = rec["id"]
                info_batch.append(
                    (
                        cid,
                        rec["title"],
                        rec["cvss"],
                        rec["product_display"],
                        rec["fixed"],
                        rec["published"],
                        rec["modified"],
                    )
                )
                if rec["month"] > 0:
                    month_batch.append((rec["month"], cid, rec["month"]))
                cwe_str = ", ".join(rec["cwes"]) if rec["cwes"] else None
                if any((rec["cvss"] is not None, rec["vendor"], rec["product"], cwe_str)):
                    backfill_batch.append((rec["cvss"], rec["vendor"], rec["product"], cwe_str, cid))
                for cwe_id in rec["cwes"]:
                    cwe_links.append(("cve", cid, "has_cwe", "cwe", cwe_id, 1.0))
                processed += 1
                if len(info_batch) >= 1000:
                    _flush()

            _flush()
            links_added = sync_entity_links_for_source(conn, "cvelist_v5", cwe_links) if cwe_links else 0

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "cvelist_v5_at", utc_now_iso())
                save_git_head(conn, "cvelist_v5", remote_sha)
                if processed > 0:
                    touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {
            "not_modified": False,
            "records_processed": processed,
            "cve_map_months_updated": months_updated,
            "entity_links_added": links_added,
            "cve_info_total": int(conn.execute("SELECT COUNT(*) FROM cve_info").fetchone()[0]),
        }
    finally:
        conn.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ---------------------------------------------------------------------------
# 4. Modular OSV.dev Bulk Ecosystem Ingestor -> `osv_advisories`
# ---------------------------------------------------------------------------
def _fallback_cvss3_base_score(vector: str) -> float | None:
    """Pure-Python CVSS v3.0 / v3.1 base score calculator fallback when `core.cves.compute_cvss_base_score` is absent."""
    vec = (vector or "").strip().upper()
    if not (vec.startswith("CVSS:3.0/") or vec.startswith("CVSS:3.1/")):
        return None
    parts: dict[str, str] = {}
    for seg in vec.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k] = v
    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}.get(parts.get("AV", ""))
    ac_w = {"L": 0.77, "H": 0.44}.get(parts.get("AC", ""))
    ui_w = {"N": 0.85, "R": 0.62}.get(parts.get("UI", ""))
    sc = parts.get("S", "")
    pr_key = parts.get("PR", "")
    if sc == "U":
        pr_w = {"N": 0.85, "L": 0.62, "H": 0.27}.get(pr_key)
    elif sc == "C":
        pr_w = {"N": 0.85, "L": 0.68, "H": 0.50}.get(pr_key)
    else:
        pr_w = None
    cia = {"N": 0.0, "L": 0.22, "H": 0.56}
    c_w = cia.get(parts.get("C", ""))
    i_w = cia.get(parts.get("I", ""))
    a_w = cia.get(parts.get("A", ""))
    if any(x is None for x in (av_w, ac_w, pr_w, ui_w, c_w, i_w, a_w)):
        return None
    assert av_w is not None and ac_w is not None and pr_w is not None and ui_w is not None
    assert c_w is not None and i_w is not None and a_w is not None
    iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w))
    if sc == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av_w * ac_w * pr_w * ui_w
    raw = min(impact + exploitability, 10.0) if sc == "U" else min(1.08 * (impact + exploitability), 10.0)
    # CVSS 3.1 Roundup(x): round up to nearest 0.1 using 1e5 integer precision
    int_input = round(raw * 100000)
    if (int_input % 10000) == 0:
        return round(int_input / 100000.0, 1)
    return round((math.floor(int_input / 10000.0) + 1) / 10.0, 1)


def _compute_osv_cvss(score_val: Any) -> float | None:
    """Compute numeric CVSS base score from an OSV `severity[].score` number or CVSS vector string."""
    if isinstance(score_val, (int, float)) and not isinstance(score_val, bool):
        f = float(score_val)
        return round(f, 1) if 0.0 <= f <= 10.0 else None
    if not isinstance(score_val, str):
        return None
    s = score_val.strip()
    if not s:
        return None
    try:
        f = float(s)
        if 0.0 <= f <= 10.0:
            return round(f, 1)
    except ValueError:
        pass
    try:
        from ..core import cves as core_cves

        fn = getattr(core_cves, "compute_cvss_base_score", None)
        if callable(fn):
            val = fn(s)
            if val is not None:
                return float(val)
    except Exception:
        pass
    return _fallback_cvss3_base_score(s)


def _severity_label_from_cvss(cvss: float | None) -> str | None:
    if cvss is None:
        return None
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "none"


def _parse_osv_record(doc: dict[str, Any], default_ecosystem: str = "") -> list[tuple[Any, ...]]:
    adv_id = str(doc.get("id") or "").strip()
    if not adv_id or doc.get("withdrawn"):
        return []
    aliases = [str(a).strip() for a in (doc.get("aliases") or []) if a]
    summary = _short(doc.get("summary") or "", 400) or None
    details = _short(doc.get("details") or "", 2000) or None
    published = str(doc.get("published") or "")[:32] or None
    modified = str(doc.get("modified") or "")[:32] or None
    refs = [str(r.get("url")).strip() for r in (doc.get("references") or []) if isinstance(r, dict) and r.get("url")][:10]

    db_spec = doc.get("database_specific") if isinstance(doc.get("database_specific"), dict) else {}
    severity = str(db_spec.get("severity") or "").strip().lower() or None
    if severity == "moderate":
        severity = "medium"
    cvss: float | None = None
    for sev_ent in doc.get("severity") or []:
        if not isinstance(sev_ent, dict):
            continue
        score = _compute_osv_cvss(sev_ent.get("score"))
        if score is not None:
            cvss = score
            break
    if severity is None and cvss is not None:
        severity = _severity_label_from_cvss(cvss)

    now = utc_now_iso()
    rows: list[tuple[Any, ...]] = []
    affected_list = doc.get("affected") or []
    for idx, aff in enumerate(affected_list):
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") if isinstance(aff.get("package"), dict) else {}
        eco = str(pkg.get("ecosystem") or default_ecosystem or "").strip()
        pkg_name = str(pkg.get("name") or "").strip()
        if not eco or not pkg_name:
            continue

        ranges = aff.get("ranges") if isinstance(aff.get("ranges"), list) else []
        versions = [str(v).strip() for v in (aff.get("versions") or []) if v] if isinstance(aff.get("versions"), list) else []
        fixed: list[str] = []
        canonical_ranges: list[dict[str, Any]] = []
        for rg in ranges:
            if not isinstance(rg, dict):
                continue
            canonical_ranges.append(rg)
            for ev in rg.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fv = str(ev["fixed"]).strip()
                    if fv and fv not in fixed:
                        fixed.append(fv)
        # Preserve explicit OSV versions inside the canonical list format expected by
        # `core.cves.osv_version_affected()` and `core.workflows` (zero schema mismatch!)
        if versions:
            canonical_ranges.append({"type": "EXPLICIT", "versions": versions[:200]})

        row_id = adv_id if idx == 0 else f"{adv_id}#{idx}"
        rows.append(
            (
                row_id,
                eco,
                pkg_name,
                json.dumps(aliases),
                summary,
                details,
                severity,
                cvss,
                json.dumps(canonical_ranges, separators=(",", ":")),
                json.dumps(fixed),
                published,
                modified,
                json.dumps(refs),
                now,
            )
        )
    return rows


def ingest_osv(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    ecosystems: Sequence[str] = DEFAULT_OSV_ECOSYSTEMS,
    source_dir: Path | str | None = None,
    max_per_ecosystem: int | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Ingest OSV.dev bulk ecosystem advisories (offline dir/zips or GCS dumps) into `osv_advisories`."""
    conn = connect_db(db_path, init_schema=True)
    try:
        ensure_ingest_schema(conn)
        upsert_sql = """
            INSERT INTO osv_advisories (
                id, ecosystem, package, aliases_json, summary, details, severity, cvss,
                affected_ranges, fixed_versions, published, modified, refs_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                ecosystem       = excluded.ecosystem,
                package         = excluded.package,
                aliases_json    = excluded.aliases_json,
                summary         = excluded.summary,
                details         = excluded.details,
                severity        = excluded.severity,
                cvss            = excluded.cvss,
                affected_ranges = excluded.affected_ranges,
                fixed_versions  = excluded.fixed_versions,
                published       = excluded.published,
                modified        = excluded.modified,
                refs_json       = excluded.refs_json,
                updated_at      = excluded.updated_at
        """

        per_eco: dict[str, Any] = {}
        osv_links: list[tuple[str, str, str, str, str, float]] = []
        total_upserted = 0

        with track_fetch_run(
            conn,
            "osv",
            config={"ecosystems": list(ecosystems), "source_dir": str(source_dir) if source_dir else None},
        ) as run:
            def _ingest_zip_bytes(eco: str, raw_zip: bytes) -> int:
                batch: list[tuple[Any, ...]] = []
                n_eco = 0
                total_decompressed = 0
                with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
                    for info in sorted(zf.infolist(), key=lambda i: i.filename):
                        name = info.filename
                        if info.is_dir() or not name.endswith(".json"):
                            continue
                        rem = MAX_OSV_ARCHIVE_BYTES - total_decompressed
                        if rem <= 0:
                            raise ValueError(f"OSV zip for {eco} exceeded cumulative decompressed cap")
                        try:
                            raw_entry = read_zip_member_bounded(
                                zf,
                                info,
                                max_entry_bytes=MAX_OSV_ENTRY_BYTES,
                                remaining_total=rem,
                            )
                        except ValueError:
                            raise
                        except Exception:
                            continue
                        total_decompressed += len(raw_entry)
                        try:
                            doc = json.loads(raw_entry.decode("utf-8", errors="replace"))
                        except Exception:
                            continue
                        if not isinstance(doc, dict):
                            continue
                        parsed = _parse_osv_record(doc, default_ecosystem=eco)
                        for row in parsed:
                            batch.append(row)
                            for alias in json.loads(row[3] or "[]"):
                                if _CVE_ID_RE.match(str(alias).upper()):
                                    osv_links.append(("osv", str(row[0]), "alias_cve", "cve", str(alias).upper(), 1.0))
                        n_eco += len(parsed)
                        if len(batch) >= 500:
                            conn.execute("BEGIN IMMEDIATE")
                            try:
                                conn.executemany(upsert_sql, batch)
                                conn.execute("COMMIT")
                            except BaseException:
                                conn.execute("ROLLBACK")
                                raise
                            run.items_attempted += len(batch)
                            run.items_succeeded += len(batch)
                            batch.clear()
                        if max_per_ecosystem and n_eco >= max_per_ecosystem:
                            break
                if batch:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        conn.executemany(upsert_sql, batch)
                        conn.execute("COMMIT")
                    except BaseException:
                        conn.execute("ROLLBACK")
                        raise
                    run.items_attempted += len(batch)
                    run.items_succeeded += len(batch)
                return n_eco

            if source_dir is not None:
                sdir = Path(source_dir)
                # Support local <eco>.zip, <eco>/*.json, or flat *.json
                flat_jsons = [p for p in sorted(sdir.glob("*.json")) if p.is_file()]
                if flat_jsons:
                    batch: list[tuple[Any, ...]] = []
                    for jf in flat_jsons:
                        try:
                            doc = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                        except Exception:
                            continue
                        if isinstance(doc, dict):
                            parsed = _parse_osv_record(doc)
                            for row in parsed:
                                batch.append(row)
                                for alias in json.loads(row[3] or "[]"):
                                    if _CVE_ID_RE.match(str(alias).upper()):
                                        osv_links.append(("osv", str(row[0]), "alias_cve", "cve", str(alias).upper(), 1.0))
                    if batch:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.executemany(upsert_sql, batch)
                            conn.execute("COMMIT")
                        except BaseException:
                            conn.execute("ROLLBACK")
                            raise
                        total_upserted += len(batch)
                        run.items_attempted += len(batch)
                        run.items_succeeded += len(batch)
                        per_eco["local_json"] = len(batch)

                for zpath in sorted(sdir.glob("*.zip")):
                    eco_name = zpath.stem
                    cnt = _ingest_zip_bytes(eco_name, zpath.read_bytes())
                    per_eco[eco_name] = cnt
                    total_upserted += cnt
            else:
                with httpx.Client(timeout=90.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                    for eco in ecosystems:
                        url = f"{OSV_GCS_BASE}/{urllib.parse.quote(eco, safe='')}/all.zip"
                        has_eco = int(
                            conn.execute(
                                "SELECT COUNT(*) FROM osv_advisories WHERE lower(ecosystem) = lower(?)", (eco,)
                            ).fetchone()[0]
                        ) > 0
                        cache_key = f"osv:{eco.lower()}"
                        resp, not_mod = resilient_http_get(
                            client,
                            url,
                            conn=conn,
                            cache_key=cache_key,
                            use_cache=(not force) and has_eco,
                            timeout=90.0,
                        )
                        if not_mod or resp is None:
                            per_eco[eco] = {"not_modified": True}
                            continue
                        cnt = _ingest_zip_bytes(eco, resp.content)
                        save_http_cache_headers(conn, cache_key, resp)
                        per_eco[eco] = cnt
                        total_upserted += cnt

            links_added = sync_entity_links_for_source(conn, "osv", osv_links) if osv_links else 0

            if total_upserted > 0:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    set_meta(conn, "osv_at", utc_now_iso())
                    touch_data_at(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

        return {
            "advisories_upserted": total_upserted,
            "per_ecosystem": per_eco,
            "entity_links_added": links_added,
            "osv_total": int(conn.execute("SELECT COUNT(*) FROM osv_advisories").fetchone()[0]),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 5. ProjectDiscovery Chaos Subdomains (compact .txt.gz <= 40 MiB cap)
# ---------------------------------------------------------------------------
def ingest_chaos(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    subdomains_dir: Path | str = DEFAULT_SUBDOMAINS_DIR,
    max_programs: int = 250,
    max_total_mb: float = 38.0,
    force: bool = False,
) -> dict[str, Any]:
    """Download Chaos subdomain archives for matching H1 programs under disk budget."""
    out_dir = Path(subdomains_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    max_bytes = int(max_total_mb * 1048576)

    conn = connect_db(db_path, init_schema=True)
    try:
        with track_fetch_run(
            conn,
            "chaos",
            gap_ms=350,
            config={"max_programs": max_programs, "max_total_mb": max_total_mb},
        ) as run:
            has_assets = int(conn.execute("SELECT COUNT(*) FROM program_assets").fetchone()[0]) > 0
            with httpx.Client(timeout=60.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                index_resp, not_mod = resilient_http_get(
                    client,
                    f"{CHAOS_BASE}/index.json",
                    conn=conn,
                    cache_key="chaos_index",
                    use_cache=(not force) and has_assets,
                    timeout=60.0,
                )
                if not_mod or index_resp is None:
                    cur_bytes = sum(p.stat().st_size for p in out_dir.glob("*.txt.gz") if p.is_file())
                    return {
                        "not_modified": True,
                        "programs_updated": 0,
                        "programs_skipped_current": 0,
                        "programs_budget_skipped": 0,
                        "programs_failed": 0,
                        "subdomains_written": 0,
                        "disk_mib": round(cur_bytes / 1048576, 2),
                    }
                entries = index_resp.json()

                # Match against BOTH real reports.program handles AND programs.handle slugs
                ours: set[str] = set()
                for row in conn.execute("SELECT DISTINCT lower(program) AS h FROM reports WHERE program IS NOT NULL"):
                    if row["h"]:
                        ours.add(row["h"])
                for row in conn.execute("SELECT DISTINCT lower(handle) AS h FROM programs WHERE handle IS NOT NULL"):
                    if row["h"]:
                        ours.add(row["h"])

                known: dict[str, str | None] = {
                    row["handle"]: row["source_updated"]
                    for row in conn.execute("SELECT handle, source_updated FROM program_assets")
                }

                candidates: list[tuple[str, dict[str, Any]]] = []
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    m = _H1_PROG_RE.search(str(e.get("program_url") or ""))
                    if not m:
                        continue
                    handle = m.group(1).lower()
                    url = str(e.get("URL") or "")
                    if handle not in ours or not e.get("count") or not _CHAOS_ZIP_RE.match(url):
                        continue
                    candidates.append((handle, e))

                candidates.sort(key=lambda item: int(item[1].get("count") or 0))

                cur_bytes = sum(p.stat().st_size for p in out_dir.glob("*.txt.gz") if p.is_file())
                done = 0
                skipped = 0
                failed = 0
                budget_skipped = 0
                total_names = 0

                save_sql = """
                    INSERT INTO program_assets (handle, total, roots, branches, source, source_updated, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(handle) DO UPDATE SET
                        total          = excluded.total,
                        roots          = excluded.roots,
                        branches       = excluded.branches,
                        source         = excluded.source,
                        source_updated = excluded.source_updated,
                        updated_at     = excluded.updated_at
                """

                for handle, e in candidates:
                    day = str(e.get("last_updated") or "")[:10]
                    gz_file = out_dir / f"{handle}.txt.gz"
                    if known.get(handle) == day and gz_file.exists():
                        skipped += 1
                        continue
                    if done >= max_programs:
                        break
                    if cur_bytes >= max_bytes:
                        budget_skipped += 1
                        continue

                    run.items_attempted += 1
                    try:
                        r, _ = resilient_http_get(client, str(e["URL"]), use_cache=False, timeout=60.0)
                        if r is None:
                            continue
                        all_hosts: set[str] = set()
                        roots: list[list[Any]] = []
                        decompressed_total = 0
                        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                            for info in zf.infolist():
                                fname = info.filename
                                if info.is_dir() or not re.match(r"^\w[\w.-]*\.txt$", fname):
                                    continue
                                root_name = fname[:-4].lower()
                                k = 0
                                raw_member = read_zip_member_bounded(
                                    zf,
                                    info,
                                    max_entry_bytes=MAX_CHAOS_UNCOMPRESSED_BYTES,
                                    remaining_total=MAX_CHAOS_UNCOMPRESSED_BYTES - decompressed_total,
                                )
                                decompressed_total += len(raw_member)
                                raw_lines = raw_member.decode("utf-8", errors="ignore").split("\n")
                                for line in raw_lines:
                                    h = line.strip().lower().removeprefix("*.")
                                    if _HOST_RE.match(h) and h not in all_hosts:
                                        all_hosts.add(h)
                                        k += 1
                                if k and _HOST_RE.match(root_name):
                                    roots.append([root_name, k])
                        if not all_hosts:
                            continue

                        sorted_hosts = sorted(all_hosts, key=lambda h: ".".join(reversed(h.split("."))))
                        gz_blob = gzip.compress(("\n".join(sorted_hosts) + "\n").encode("utf-8"), compresslevel=6)
                        if cur_bytes + len(gz_blob) > max_bytes:
                            budget_skipped += 1
                            continue

                        old_sz = gz_file.stat().st_size if gz_file.exists() else 0
                        gz_file.write_bytes(gz_blob)
                        cur_bytes += len(gz_blob) - old_sz

                        roots.sort(key=lambda x: x[1], reverse=True)
                        top_root, top_n = roots[0] if roots else ("", 0)
                        dominant = len(roots) == 1 or (sorted_hosts and top_n / len(sorted_hosts) > 0.75)
                        branches: list[list[Any]] = [[rn, rn, k] for rn, k in roots[1 if dominant else 0 :]]
                        if dominant and top_root:
                            suffix = "." + top_root
                            counts: dict[str, int] = defaultdict(int)
                            for h in sorted_hosts:
                                if h == top_root or not h.endswith(suffix):
                                    continue
                                label = h[: -len(suffix)].split(".")[-1]
                                counts[label] += 1
                            branches.extend([[lbl, f"{lbl}.{top_root}", k] for lbl, k in counts.items()])
                        branches.sort(key=lambda x: x[2], reverse=True)
                        branches = branches[:28]

                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.execute(
                                save_sql,
                                (
                                    handle,
                                    len(sorted_hosts),
                                    json.dumps(roots),
                                    json.dumps(branches),
                                    "chaos",
                                    day,
                                    utc_now_iso(),
                                ),
                            )
                            conn.execute("COMMIT")
                        except BaseException:
                            conn.execute("ROLLBACK")
                            raise

                        done += 1
                        total_names += len(sorted_hosts)
                        run.items_succeeded += 1
                        run.last_cursor = handle
                        run.flush()
                    except Exception:
                        failed += 1
                        run.items_failed += 1
                    time.sleep(0.25)

                save_http_cache_headers(conn, "chaos_index", index_resp)

            if done > 0:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    set_meta(conn, "chaos_at", utc_now_iso())
                    touch_data_at(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

        return {
            "not_modified": False,
            "programs_updated": done,
            "programs_skipped_current": skipped,
            "programs_budget_skipped": budget_skipped,
            "programs_failed": failed,
            "subdomains_written": total_names,
            "disk_mib": round(cur_bytes / 1048576, 2),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 6. Hardened Local Program Logos -> data/logos/<slug>.<ext>
#    HTTPS + host allowlist + 2 MiB streaming cap + SVG XSS/script rejection
# ---------------------------------------------------------------------------
def _logo_slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


def is_allowed_logo_url(url: str, *, resolve_dns: bool = False) -> bool:
    """Enforce HTTPS-only, strict host allowlist, and optional DNS-rebinding global-IP check."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return False
    # Reject raw IP literals (IPv4/IPv6)
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    allowed = host in ALLOWED_LOGO_HOST_EXACT or any(host.endswith(suf) for suf in ALLOWED_LOGO_HOST_SUFFIXES)
    if not allowed:
        return False
    if resolve_dns and not validate_global_host(host):
        return False
    return True


def _split_xml_qname(qname: str) -> tuple[str, str]:
    if qname.startswith("{") and "}" in qname:
        ns, local = qname[1:].split("}", 1)
        return ns, local
    return "", qname


def _validate_svg_strict(data: bytes) -> tuple[bool, str]:
    """Validate SVG bytes via defusedxml strict element/attribute allowlist (blocks XXE, entity bypasses & XSS)."""
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False, "invalid_svg_utf8"
    try:
        root = DET.fromstring(data)
    except Exception:
        return False, "unsafe_or_invalid_svg_xml"

    root_ns, root_tag = _split_xml_qname(root.tag)
    if root_tag.lower() != "svg" or root_ns not in _SVG_ALLOWED_NS:
        return False, "not_svg_root"

    node_count = 0
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        elem, depth = stack.pop()
        if depth > MAX_SVG_DEPTH:
            return False, "svg_depth_exceeded"
        node_count += 1
        if node_count > MAX_SVG_NODES:
            return False, "svg_nodes_exceeded"

        ns, local = _split_xml_qname(str(elem.tag))
        if ns not in _SVG_ALLOWED_NS or local.lower() not in _SVG_ALLOWED_ELEMENTS:
            return False, f"disallowed_svg_element:{local}"

        for raw_attr, raw_val in elem.attrib.items():
            a_ns, a_local = _split_xml_qname(str(raw_attr))
            a_low = a_local.lower()
            # Reject event handlers, links/external refs, style CSS smuggling, and foreign XML namespaces
            if a_ns and a_ns not in ("http://www.w3.org/XML/1998/namespace",):
                return False, f"disallowed_svg_attr_ns:{a_ns}"
            if a_low.startswith("on") or a_low in ("href", "style", "src", "action", "formaction", "data"):
                return False, f"disallowed_svg_attr:{a_low}"
            canon_attr = f"xml:{a_low}" if a_ns == "http://www.w3.org/XML/1998/namespace" else a_low
            if canon_attr not in _SVG_ALLOWED_ATTRS:
                return False, f"disallowed_svg_attr:{canon_attr}"
            val_str = str(raw_val or "")
            if _SVG_UNSAFE_VAL_RE.search(val_str):
                return False, f"unsafe_svg_attr_value:{canon_attr}"

        for child in list(elem):
            stack.append((child, depth + 1))

    return True, "ok"


def validate_logo_bytes(data: bytes, content_type: str = "") -> tuple[bool, str, str]:
    """Validate downloaded/seeded logo bytes against magic headers and strict defusedxml SVG allowlist.

    Returns `(is_valid, extension, reason)`.
    """
    if not data or len(data) <= 32 or len(data) > MAX_LOGO_BYTES:
        return False, "", "invalid_size"

    head = data[:512].lstrip()
    ctype = (content_type or "").lower()

    # Raster magic-byte verification first
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return True, ".png", "ok"
    if data.startswith(b"\xff\xd8\xff"):
        return True, ".jpg", "ok"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return True, ".gif", "ok"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return True, ".webp", "ok"

    # SVG validation: strict defusedxml parse + static element/attribute allowlist
    is_svg_like = "svg" in ctype or head.startswith((b"<svg", b"<?xml"))
    if is_svg_like:
        ok_svg, reason = _validate_svg_strict(data)
        if not ok_svg:
            return False, "", reason
        return True, ".svg", "ok"

    return False, "", "unsupported_image_format"


def _download_safe_logo(
    client: httpx.Client,
    url: str,
    *,
    max_bytes: int = MAX_LOGO_BYTES,
    max_redirects: int = 3,
) -> tuple[bytes | None, str, str]:
    """Stream-download a logo enforcing HTTPS + host allowlist + global DNS IP check on every redirect."""
    cur_url = url.strip()
    for _hop in range(max_redirects + 1):
        if not is_allowed_logo_url(cur_url, resolve_dns=True):
            return None, "", "disallowed_url"
        with client.stream("GET", cur_url, follow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location")
                if not loc:
                    return None, "", "empty_redirect"
                cur_url = urllib.parse.urljoin(cur_url, loc.strip())
                continue
            if resp.status_code != 200:
                return None, "", f"http_{resp.status_code}"
            ctype = resp.headers.get("content-type") or ""
            buf = bytearray()
            for chunk in resp.iter_bytes(chunk_size=32768):
                if not chunk:
                    continue
                if len(buf) + len(chunk) > max_bytes:
                    return None, "", "exceeds_2mib_cap"
                buf.extend(chunk)
            ok, ext, reason = validate_logo_bytes(bytes(buf), ctype)
            if not ok:
                return None, "", reason
            return bytes(buf), ext, "ok"
    return None, "", "too_many_redirects"


def ingest_logos(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    logos_dir: Path | str = DEFAULT_LOGOS_DIR,
    max_logos: int = 500,
    seed_dir: Path | str | None = None,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Populate `data/logos/` and `programs.logo_file` (basename) with strict SSRF, size & SVG-XSS guards."""
    out_dir = Path(logos_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    seed_map: dict[str, Path] = {}
    if seed_dir is not None:
        sp = Path(seed_dir)
        if sp.exists() and sp.is_dir():
            for f in sp.iterdir():
                if f.is_file() and f.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif"):
                    seed_map[f.stem.lower()] = f

    conn = connect_db(db_path, init_schema=True)
    try:
        with track_fetch_run(conn, "logos", config={"max_logos": max_logos}) as run:
            top_programs = conn.execute(
                """
                SELECT COALESCE(program_name, program) AS name, COUNT(*) AS n
                FROM reports
                WHERE COALESCE(program_name, program) IS NOT NULL
                GROUP BY 1
                ORDER BY 2 DESC
                LIMIT ?
                """,
                (max_logos,),
            ).fetchall()

            existing = {
                row["name"]: dict(row)
                for row in conn.execute("SELECT name, handle, logo_url, logo_file FROM programs").fetchall()
            }

            copied = 0
            downloaded = 0
            skipped = 0
            rejected = 0
            failed = 0

            own_client = client is None
            http_client = client or httpx.Client(
                timeout=15.0, follow_redirects=False, headers={"User-Agent": USER_AGENT}
            )
            try:
                for row in top_programs:
                    name = str(row["name"])
                    slug = _logo_slug(name)
                    if not slug:
                        continue
                    cur = existing.get(name, {})
                    cur_file = cur.get("logo_file")
                    if cur_file and (out_dir / Path(cur_file).name).exists():
                        skipped += 1
                        continue

                    run.items_attempted += 1
                    saved_name: str | None = None

                    # 1) Try local seed cache first (instant, zero network, still validated!)
                    cand_seed = seed_map.get(slug) or (
                        seed_map.get(str(cur.get("handle") or "").lower()) if cur.get("handle") else None
                    )
                    if cand_seed and cand_seed.exists():
                        raw_seed = cand_seed.read_bytes()
                        ok_seed, ext_seed, _ = validate_logo_bytes(raw_seed, cand_seed.suffix)
                        if ok_seed:
                            saved_name = f"{slug}{ext_seed}"
                            (out_dir / saved_name).write_bytes(raw_seed)
                            copied += 1
                        else:
                            rejected += 1
                            run.items_failed += 1
                            continue
                    else:
                        # 2) Download from programs.logo_url with strict HTTPS + host allowlist + 2 MiB + SVG guard
                        logo_url = cur.get("logo_url")
                        if logo_url and isinstance(logo_url, str) and logo_url.strip():
                            try:
                                blob, ext, reason = _download_safe_logo(http_client, logo_url)
                                if blob is not None and ext:
                                    saved_name = f"{slug}{ext}"
                                    (out_dir / saved_name).write_bytes(blob)
                                    downloaded += 1
                                    time.sleep(0.1)
                                else:
                                    rejected += 1
                                    run.items_failed += 1
                                    continue
                            except Exception:
                                failed += 1
                                run.items_failed += 1
                                continue

                    if saved_name:
                        now = utc_now_iso()
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.execute(
                                """
                                INSERT INTO programs (name, handle, logo_file, updated_at)
                                VALUES (?, ?, ?, ?)
                                ON CONFLICT(name) DO UPDATE SET
                                    logo_file  = excluded.logo_file,
                                    updated_at = excluded.updated_at
                                """,
                                (name, cur.get("handle") or slug, saved_name, now),
                            )
                            conn.execute("COMMIT")
                        except BaseException:
                            conn.execute("ROLLBACK")
                            raise
                        run.items_succeeded += 1
                        run.last_cursor = saved_name
            finally:
                if own_client:
                    http_client.close()

            if copied > 0 or downloaded > 0:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    set_meta(conn, "logos_at", utc_now_iso())
                    touch_data_at(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

        return {
            "copied_local": copied,
            "downloaded": downloaded,
            "skipped_existing": skipped,
            "rejected_unsafe": rejected,
            "failed": failed,
            "total_with_logo": conn.execute(
                "SELECT COUNT(*) FROM programs WHERE logo_file IS NOT NULL"
            ).fetchone()[0],
        }
    finally:
        conn.close()
