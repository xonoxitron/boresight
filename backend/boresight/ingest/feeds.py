"""Supplementary offline offensive-security intelligence feeds for Boresight.

- PayloadsAllTheThings (MIT) -> `techniques` (+ trigger-synced `techniques_fts`)
- Sparse 7-dir `nuclei-templates` (MIT, ~13 MiB vs 814 MiB full repo) + CISA KEV + FIRST EPSS
  -> `cves` (+ `cves_fts`), `cve_info` (+ `cve_info_fts`), `cve_map` (~433k rows)
- ProjectDiscovery Chaos public dataset -> `data/subdomains/<handle>.txt.gz` (<= 40 MiB) + `program_assets`
- Program logos -> `data/logos/<slug>.<ext>` + `programs.logo_file` (basename)
"""

from __future__ import annotations

import gzip
import io
import json
import re
import shutil
import subprocess
import time
import urllib.parse
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx
import yaml

from ._db import (
    DEFAULT_DB_PATH,
    DEFAULT_LOGOS_DIR,
    DEFAULT_SUBDOMAINS_DIR,
    connect_db,
    set_meta,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
)

USER_AGENT = "boresight-ingest/0.1"

PATT_REPO = "https://github.com/swisskyrepo/PayloadsAllTheThings"
NUCLEI_REPO = "https://github.com/projectdiscovery/nuclei-templates"
NUCLEI_CVE_DIRS = (
    "http/cves",
    "network/cves",
    "javascript/cves",
    "code/cves",
    "headless/cves",
    "dast/cves",
    "websocket/cves",
)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CHAOS_BASE = "https://chaos-data.projectdiscovery.io"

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
_HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,24}$")
_H1_PROG_RE = re.compile(r"hackerone\.com/([\w-]+)", re.I)
_CHAOS_ZIP_RE = re.compile(r"^https://chaos-data\.projectdiscovery\.io/[\w.-]+\.zip$")


def _short(val: Any, limit: int) -> str:
    txt = re.sub(r"\s+", " ", str(val if val is not None else "")).strip()
    return (txt[: limit - 1] + "…") if len(txt) > limit else txt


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


# ---------------------------------------------------------------------------
# 1. PayloadsAllTheThings (MIT)
# ---------------------------------------------------------------------------
def ingest_payloads(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    source_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Shallow-clone PayloadsAllTheThings to /tmp/patt-sync, ingest into `techniques`, and clean up."""
    tmp_dir = Path("/tmp/patt-sync")
    owned_tmp = source_dir is None
    work_dir = Path(source_dir) if source_dir is not None else tmp_dir

    conn = connect_db(db_path, init_schema=True)
    try:
        with track_fetch_run(conn, "payloads", config={"repo": PATT_REPO}) as run:
            if owned_tmp:
                if tmp_dir.exists():
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                subprocess.run(
                    ["git", "clone", "--depth", "1", "--quiet", PATT_REPO + ".git", str(tmp_dir)],
                    check=True,
                )

            rows: list[tuple[str, str, str | None, str, str, str]] = []
            topics: set[str] = set()

            for entry in sorted(work_dir.iterdir(), key=lambda p: p.name):
                if not entry.is_dir() or entry.name.startswith((".", "_")):
                    continue
                topic = entry.name
                class_id: str | None = None
                for pat, cid in TOPIC_CLASS:
                    if pat.search(topic):
                        class_id = cid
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

                    def flush() -> None:
                        nonlocal buf
                        text = "\n".join(buf).strip()
                        buf = []
                        leaf = trail[-1] if trail else ""
                        if len(text) < 40 or _SKIP_LEAF_RE.match(leaf):
                            return
                        non_empty = [t for t in trail[1:] if t]
                        path_str = " > ".join(non_empty) or (
                            "Overview" if rel.endswith("README.md") else md_file.stem
                        )
                        url_full = f"{page_url}#{anchor}" if anchor else page_url
                        for i in range(0, len(text), 6000):
                            rows.append(
                                ("PayloadsAllTheThings", topic, class_id, path_str, text[i : i + 6000], url_full)
                            )
                        topics.add(topic)

                    raw_text = md_file.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
                    for line in raw_text.split("\n"):
                        if _FENCE_RE.match(line):
                            fence = not fence
                        hm = None if fence else _MD_HDR_RE.match(line)
                        if not hm:
                            buf.append(line)
                            continue
                        flush()
                        lvl = len(hm.group(1))
                        hdr_clean = re.sub(r"[`*]", "", hm.group(2)).strip()
                        while len(trail) < lvl:
                            trail.append("")
                        trail = trail[:lvl]
                        trail[lvl - 1] = hdr_clean
                        anchor = re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", hm.group(2).lower()).strip())
                    flush()

            # Refresh atomically in bounded chunks so triggers keep techniques_fts clean
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM techniques WHERE source = 'PayloadsAllTheThings'")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

            ins_sql = """
                INSERT INTO techniques (source, topic, class_id, path, text, url)
                VALUES (?, ?, ?, ?, ?, ?)
            """
            for start in range(0, len(rows), 250):
                batch = rows[start : start + 250]
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.executemany(ins_sql, batch)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                run.items_attempted += len(batch)
                run.items_succeeded += len(batch)
                run.flush()

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "payloads_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {"passages": len(rows), "topics": len(topics)}
    finally:
        conn.close()
        if owned_tmp and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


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


def ingest_cves(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    nuclei_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Ingest sparse 7-dir Nuclei CVE templates + CISA KEV + FIRST EPSS -> `cves`, `cve_info`, `cve_map`."""
    tmp_dir = Path("/tmp/nuclei-cves-sync")
    owned_tmp = nuclei_dir is None
    work_dir = Path(nuclei_dir) if nuclei_dir is not None else tmp_dir

    conn = connect_db(db_path, init_schema=True)
    try:
        # ---- Stage A: Sparse Nuclei CVE templates ----
        nuclei_rows: list[tuple[Any, ...]] = []
        bad_yaml = 0
        with track_fetch_run(conn, "nuclei_cves", config={"sparse_dirs": list(NUCLEI_CVE_DIRS)}) as nrun:
            if owned_tmp:
                if tmp_dir.exists():
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                subprocess.run(
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "--filter=blob:none",
                        "--sparse",
                        "--quiet",
                        NUCLEI_REPO + ".git",
                        str(tmp_dir),
                    ],
                    check=True,
                )
                subprocess.run(
                    ["git", "-C", str(tmp_dir), "sparse-checkout", "set", *NUCLEI_CVE_DIRS],
                    check=True,
                )

            yaml_files = sorted(
                p for p in work_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".yaml", ".yml") and "/.git/" not in p.as_posix()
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

        # ---- Stage B: CISA KEV ----
        kev_total = 0
        kev_added_new = 0
        with track_fetch_run(conn, "cisa_kev", config={"url": KEV_URL}) as krun:
            with httpx.Client(timeout=30.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                resp = client.get(KEV_URL)
                resp.raise_for_status()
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

        # Mirror cves headlines/products into cve_info so cve_info_fts works immediately offline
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
        with track_fetch_run(conn, "epss", config={"url": EPSS_URL}) as erun:
            with httpx.Client(timeout=45.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                resp = client.get(EPSS_URL)
                resp.raise_for_status()
                csv_text = gzip.decompress(resp.content).decode("utf-8", errors="replace")

            have_state: dict[str, int] = {
                r[0]: (0 if r[1] else (1 if r[2] else -1))
                for r in conn.execute("SELECT id, kev, (template IS NOT NULL) AS chk FROM cves").fetchall()
            }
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
                    map_rows.append((cid, year, band, pos, e_val, 0))

            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM cve_map")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

            for start in range(0, len(map_rows), 25000):
                chunk = map_rows[start : start + 25000]
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.executemany(
                        "INSERT INTO cve_map (id, year, band, pos, epss, month) VALUES (?, ?, ?, ?, ?, ?)",
                        chunk,
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                erun.items_attempted += len(chunk)
                erun.items_succeeded += len(chunk)
                erun.flush()

            cve_map_total = len(map_rows)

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
            "nuclei_bad_yaml": bad_yaml,
            "cisa_kev_total": kev_total,
            "cisa_kev_without_check": kev_added_new,
            "cves_epss_scored": epss_scored,
            "cve_map_registered": cve_map_total,
        }
    finally:
        conn.close()
        if owned_tmp and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# 3. ProjectDiscovery Chaos Subdomains (compact .txt.gz <= 40 MiB cap)
# ---------------------------------------------------------------------------
def ingest_chaos(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    subdomains_dir: Path | str = DEFAULT_SUBDOMAINS_DIR,
    max_programs: int = 250,
    max_total_mb: float = 38.0,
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
            with httpx.Client(timeout=60.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
                index = client.get(f"{CHAOS_BASE}/index.json")
                index.raise_for_status()
                entries = index.json()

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

                # Prefer programs with smaller/reasonable subdomain archives first so budget covers maximum programs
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

                # Sort ascending by count so we maximize breadth under the disk cap before huge 1M+ hosts archives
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
                        r = client.get(str(e["URL"]))
                        r.raise_for_status()
                        all_hosts: set[str] = set()
                        roots: list[list[Any]] = []
                        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
                            for fname in zf.namelist():
                                if not re.match(r"^\w[\w.-]*\.txt$", fname):
                                    continue
                                root_name = fname[:-4].lower()
                                k = 0
                                raw_lines = zf.read(fname).decode("utf-8", errors="ignore").split("\n")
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

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "chaos_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        return {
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
# 4. Local Program Logos -> data/logos/<slug>.<ext> (zero runtime hotlinking)
# ---------------------------------------------------------------------------
def _logo_slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")


def ingest_logos(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    logos_dir: Path | str = DEFAULT_LOGOS_DIR,
    max_logos: int = 500,
    seed_dir: Path | str | None = Path("/tmp/hexbrainai-ref/public/logos"),
) -> dict[str, Any]:
    """Populate `data/logos/` and `programs.logo_file` (basename) for top programs."""
    out_dir = Path(logos_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Index any local pre-downloaded logo cache by stem (slug)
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
            failed = 0

            with httpx.Client(timeout=15.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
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

                    # 1) Try local seed cache first (instant, zero network!)
                    cand_seed = seed_map.get(slug) or (
                        seed_map.get(str(cur.get("handle") or "").lower()) if cur.get("handle") else None
                    )
                    if cand_seed and cand_seed.exists():
                        saved_name = f"{slug}{cand_seed.suffix.lower()}"
                        shutil.copy2(cand_seed, out_dir / saved_name)
                        copied += 1
                    else:
                        # 2) Download from programs.logo_url if populated by h1_details
                        logo_url = cur.get("logo_url")
                        if logo_url and str(logo_url).startswith(("http://", "https://")):
                            try:
                                r = client.get(str(logo_url))
                                if r.status_code == 200 and len(r.content) > 64:
                                    ctype = (r.headers.get("content-type") or "").lower()
                                    ext = (
                                        ".png"
                                        if "png" in ctype
                                        else ".svg"
                                        if "svg" in ctype
                                        else ".gif"
                                        if "gif" in ctype
                                        else ".webp"
                                        if "webp" in ctype
                                        else ".jpg"
                                    )
                                    saved_name = f"{slug}{ext}"
                                    (out_dir / saved_name).write_bytes(r.content)
                                    downloaded += 1
                                    time.sleep(0.1)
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
            "failed": failed,
            "total_with_logo": conn.execute(
                "SELECT COUNT(*) FROM programs WHERE logo_file IS NOT NULL"
            ).fetchone()[0],
        }
    finally:
        conn.close()
