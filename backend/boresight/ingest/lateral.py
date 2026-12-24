"""Lateral complementary infosec knowledge base ingestion for Boresight.

Ingests openly licensed, high-signal offensive/defensive/purple-team corpora into
`techniques` (trigger-synced to `techniques_fts`) using incremental `source_key`
upserts (preserving stable IDs & Int8 embeddings), `defusedxml`, `git ls-remote`
/ `ETag` short-circuiting, and normalized `entity_links` graph materialization.

Profiles (`--profile core|cloud|blue|full`):
  core (10 sources):
    MITRE-ATTACK, MITRE-CWE, MITRE-CAPEC, OWASP-CheatSheets, OWASP-WSTG,
    GTFOBins, LOLBAS, HackTricks, SigmaHQ, Exploit-DB
  cloud (+3): Nuclei-Checks, HackTricks-Cloud, Stratus-Red-Team
  blue  (+3): Nuclei-Checks, CISA-CSA, OWASP-Standards (ASVS/API/LLM Top 10)
  full  (+6): all core + cloud + blue + Metasploit-Metadata
"""

from __future__ import annotations

import csv
import io
import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.parse
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element  # typing only; all parsing via defusedxml

import defusedxml.ElementTree as DET
import httpx
import yaml

from ._db import (
    DEFAULT_DB_PATH,
    USER_AGENT,
    connect_db,
    ensure_ingest_schema,
    is_git_repo_unchanged,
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
    verify_db_integrity,
)
from .feeds import ingest_nuclei_checks
from .indexer import CLASSES, class_for_cwe, classify_technique, materialize_entity_links

MAX_CHUNK_CHARS = 2500
MAX_CWE_XML_BYTES = 128 * 1024 * 1024  # 128 MiB bounded ZIP cap for MITRE CWE XML
_WSTG_ID_RE = re.compile(r"\bWSTG-[A-Z]{4}-\d{2}\b")
_SIGMA_ATTACK_RE = re.compile(r"\battack\.(t\d{4}(?:\.\d{3})?)\b", re.I)


def _safe_xml_fromstring(raw: bytes | str) -> Element:
    """Parse XML strictly via defusedxml (blocks XXE, DTD, and entity expansion)."""
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    return DET.fromstring(raw_bytes)


CORE_LATERAL_SOURCES: tuple[str, ...] = (
    "MITRE-ATTACK",
    "MITRE-CWE",
    "MITRE-CAPEC",
    "OWASP-CheatSheets",
    "OWASP-WSTG",
    "GTFOBins",
    "LOLBAS",
    "HackTricks",
    "SigmaHQ",
    "Exploit-DB",
)

EXTENDED_LATERAL_SOURCES: tuple[str, ...] = (
    "Nuclei-Checks",
    "HackTricks-Cloud",
    "Stratus-Red-Team",
    "CISA-CSA",
    "OWASP-Standards",
    "Metasploit-Metadata",
)

ALL_LATERAL_SOURCES: tuple[str, ...] = CORE_LATERAL_SOURCES + EXTENDED_LATERAL_SOURCES

LATERAL_PROFILES: dict[str, tuple[str, ...]] = {
    "core": CORE_LATERAL_SOURCES,
    "cloud": CORE_LATERAL_SOURCES + ("Nuclei-Checks", "HackTricks-Cloud", "Stratus-Red-Team"),
    "blue": CORE_LATERAL_SOURCES + ("Nuclei-Checks", "CISA-CSA", "OWASP-Standards"),
    "full": ALL_LATERAL_SOURCES,
}

# Source URLs & Git repos
ATTACK_URLS = (
    ("Enterprise", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"),
    ("Mobile", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"),
    ("ICS", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"),
)
CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
CAPEC_XML_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
EXPLOITDB_URLS = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "https://raw.githubusercontent.com/offensive-security/exploitdb/main/files_exploits.csv",
)
METASPLOIT_METADATA_URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
)

OWASP_CS_REPO = "https://github.com/OWASP/CheatSheetSeries"
OWASP_WSTG_REPO = "https://github.com/OWASP/wstg"
GTFOBINS_REPO = "https://github.com/GTFOBins/GTFOBins.github.io"
LOLBAS_REPO = "https://github.com/LOLBAS-Project/LOLBAS"
HACKTRICKS_REPO = "https://github.com/HackTricks-wiki/hacktricks"
HACKTRICKS_CLOUD_REPO = "https://github.com/HackTricks-wiki/hacktricks-cloud"
STRATUS_REPO = "https://github.com/DataDog/stratus-red-team"
SIGMA_REPO = "https://github.com/SigmaHQ/sigma"
CISA_CSAF_REPO = "https://github.com/cisagov/CSAF"
OWASP_ASVS_REPO = "https://github.com/OWASP/ASVS"
OWASP_API_REPO = "https://github.com/OWASP/API-Security"
OWASP_LLM_REPO = "https://github.com/OWASP/www-project-top-10-for-large-language-model-applications"

HACKTRICKS_SPARSE_DIRS = (
    "src/pentesting-web",
    "src/network-services-pentesting",
    "src/linux-hardening",
    "src/windows-hardening",
    "src/AI",
)
HACKTRICKS_CLOUD_SPARSE_DIRS = (
    "src/pentesting-cloud/aws-security",
    "src/pentesting-cloud/gcp-security",
    "src/pentesting-cloud/azure-security",
    "src/pentesting-cloud/kubernetes-security",
    "src/pentesting-cloud/docker-security",
    "src/pentesting-cloud/ci-cd-security",
)
SIGMA_SPARSE_DIRS = (
    "rules/web",
    "rules/cloud",
    "rules/application",
    "rules/network",
    "rules/identity",
)

# Supplemental keyword-to-class mapping for lateral sources beyond H1 weakness names
_LATERAL_CLASS_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bxss\b|cross[- ]site scripting|dom[- ]based|csp|content security policy|clickjacking", re.I), "XSS"),
    (re.compile(r"\bcsrf\b|cross[- ]site request forgery|xsrf", re.I), "CSRF"),
    (re.compile(r"\bssrf\b|server[- ]side request forgery|metadata service|169\.254", re.I), "SSRF"),
    (re.compile(r"\bsqli\b|sql injection|nosql injection|orm injection", re.I), "SQLI"),
    (re.compile(r"\bidor\b|bola\b|bfla\b|insecure direct object|mass assignment", re.I), "IDOR"),
    (
        re.compile(
            r"\brce\b|remote code|command execution|command injection|deserialization|ssti|template injection|"
            r"file upload|webshell|reverse[- ]shell|code execution|scripting|powershell|eval|exec\b|shell\b",
            re.I,
        ),
        "RCE",
    ),
    (re.compile(r"path traversal|directory traversal|\blfi\b|\brfi\b|file inclusion|zip slip|arbitrary file", re.I), "TRAV"),
    (
        re.compile(
            r"authentication|credential|password|oauth|saml|jwt|json web token|session|mfa|2fa|brute[- ]force|"
            r"kerberos|ntlm|pass[- ]the[- ]hash|login|sso|cookie|token",
            re.I,
        ),
        "AUTH",
    ),
    (
        re.compile(
            r"privilege escalation|authorization|access control|sudo|suid|capabilities|uac|rbac|acl|"
            r"bypass uac|impersonat|lateral movement|defense evasion|persistence|iam",
            re.I,
        ),
        "ACL",
    ),
    (
        re.compile(
            r"information disclosure|credential dumping|secrets|enumeration|reconnaissance|discovery|"
            r"exfiltration|collection|data exposure|pii|directory listing|source code",
            re.I,
        ),
        "INFO",
    ),
    (re.compile(r"open redirect|url redirection", re.I), "REDIR"),
    (re.compile(r"business logic|race condition|toctou|workflow|payment|coupon", re.I), "LOGIC"),
    (
        re.compile(
            r"buffer overflow|heap overflow|stack overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|"
            r"memory corruption|format string|integer overflow|null pointer|double free",
            re.I,
        ),
        "MEM",
    ),
    (re.compile(r"denial of service|\bdos\b|\bddos\b|redos|resource exhaustion|flood|amplification", re.I), "DOS"),
    (
        re.compile(
            r"\bxxe\b|xml external|request smuggling|crlf|header injection|ldap injection|xpath injection|"
            r"graphql|parameter pollution|prototype pollution|http/2|websocket|prompt injection",
            re.I,
        ),
        "INJ",
    ),
    (re.compile(r"cryptograph|tls|ssl|cipher|certificate|hash|hmac|random|prng|encryption|padding oracle", re.I), "CRYPTO"),
    (
        re.compile(
            r"misconfiguration|cors|cache poisoning|subdomain takeover|hardening|headers|docker|kubernetes|"
            r"aws|azure|gcp|s3|cloud|dns|smb|ssh|ftp|snmp|logging|siem|proxy",
            re.I,
        ),
        "CONF",
    ),
]

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_MD_HDR_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*$")
_SKIP_LEAF_RE = re.compile(
    r"^(?:references?|related articles?|table of contents|summary|credits?|acknowledg(?:e)?ments?|sponsors?|license|external links?)$",
    re.I,
)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def infer_class_id(*texts: str | None, source: str | None = None) -> str | None:
    """Map freeform topic/path/body/CWE texts to one of the 17 canonical Boresight class IDs."""
    non_empty = [t for t in texts if t and str(t).strip()]
    if not non_empty:
        return None
    topic = non_empty[0]
    path = non_empty[1] if len(non_empty) >= 2 else ""
    body = " ".join(non_empty[2:]) if len(non_empty) >= 3 else ""
    cid = classify_technique(topic, path, body[:400], source=source)
    if cid:
        return cid
    hay = " ".join(non_empty)
    for pat, hint_cid in _LATERAL_CLASS_HINTS:
        if pat.search(hay):
            return hint_cid
    return None


def _clean_text(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\{\{#include[^}]*\}\}", "", text)
    text = re.sub(r"<figure[\s\S]*?</figure>", "", text, flags=re.I)
    text = re.sub(r"<!--[\s\S]*?-->", "", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _truncate_clean(text: str, limit: int = MAX_CHUNK_CHARS) -> str:
    text = _clean_text(text)
    if len(text) <= limit:
        return text
    cut = text.rfind("\n", int(limit * 0.65), limit - 4)
    if cut <= 0:
        cut = text.rfind(" ", int(limit * 0.75), limit - 4)
    if cut <= 0:
        cut = limit - 4
    return text[:cut].rstrip() + "\n..."


def chunk_markdown_fence_aware(
    raw_md: str,
    *,
    fallback_path: str = "Overview",
    max_chars: int = MAX_CHUNK_CHARS,
    min_chars: int = 120,
    max_chunks: int = 8,
) -> list[tuple[str, str, str]]:
    """Fence-aware Markdown chunker returning `(section_path, anchor, text)` tuples <= max_chars."""
    text = _clean_text(raw_md)
    if len(text) < min_chars:
        return []

    if text.startswith("---\n"):
        end_fm = text.find("\n---\n", 4)
        if end_fm != -1:
            text = text[end_fm + 5 :].lstrip()

    out: list[tuple[str, str, str]] = []
    trail: list[str] = []
    buf: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    anchor = ""

    def emit_section() -> None:
        nonlocal buf
        if len(out) >= max_chunks:
            buf = []
            return
        body = _clean_text("\n".join(buf))
        buf = []
        leaf = trail[-1] if trail else ""
        if len(body) < min_chars or _SKIP_LEAF_RE.match(leaf):
            return
        parts = [p for p in trail[1:] if p] if len(trail) > 1 else [p for p in trail if p]
        sec_path = " > ".join(parts) or fallback_path

        if len(body) <= max_chars:
            out.append((sec_path, anchor, body))
            return

        pos = 0
        n = len(body)
        part_idx = 1
        while pos < n and len(out) < max_chunks:
            end = min(n, pos + max_chars)
            if end < n:
                brk = body.rfind("\n\n", pos + min_chars, end)
                if brk <= pos:
                    brk = body.rfind("\n", pos + min_chars, end)
                if brk > pos:
                    end = brk
            chunk = body[pos:end].strip()
            if len(chunk) >= min_chars:
                label = sec_path if part_idx == 1 else f"{sec_path} (part {part_idx})"
                out.append((label, anchor, chunk))
                part_idx += 1
            pos = end
            while pos < n and body[pos] in ("\n", " "):
                pos += 1

    for line in text.split("\n"):
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            ch, ln = marker[0], len(marker)
            if fence_char is None:
                fence_char, fence_len = ch, ln
            elif ch == fence_char and ln >= fence_len and line.strip() == marker:
                fence_char, fence_len = None, 0
            buf.append(line)
            continue

        if fence_char is not None:
            buf.append(line)
            continue

        hm = _MD_HDR_RE.match(line)
        if not hm:
            buf.append(line)
            continue

        emit_section()
        lvl = len(hm.group(1))
        hdr = re.sub(r"[`*]", "", hm.group(2)).strip()
        while len(trail) < lvl:
            trail.append("")
        trail = trail[:lvl]
        trail[lvl - 1] = hdr
        anchor = re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", hm.group(2).lower()).strip())

    emit_section()
    return out[:max_chunks]


def _git_sparse_clone(repo_url: str, target_dir: Path, sparse_paths: tuple[str, ...] | None = None) -> None:
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    args = ["clone", "--depth", "1", "--quiet"]
    if sparse_paths:
        args.extend(["--filter=blob:none", "--sparse"])
    args.extend([repo_url + ".git", str(target_dir)])
    run_safe_git(args, timeout=300.0, check=True)
    if sparse_paths:
        run_safe_git(["-C", str(target_dir), "sparse-checkout", "set", *sparse_paths], timeout=300.0, check=True)


def _replace_source_rows(
    conn: sqlite3.Connection,
    source: str,
    rows: list[tuple[str, str, str | None, str, str, str]],
    run: Any,
    *,
    batch_size: int = 200,
) -> dict[str, int]:
    """Incrementally sync `techniques` rows for one `source` preserving stable row IDs & embeddings."""
    return sync_techniques_source(conn, source, rows, run, batch_size=batch_size)


# ---------------------------------------------------------------------------
# 1. MITRE ATT&CK (Enterprise + Mobile + ICS STIX 2.1)
# ---------------------------------------------------------------------------
def _fetch_mitre_attack(client: httpx.Client) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "MITRE-ATTACK"
    rows: list[tuple[str, str, str | None, str, str, str]] = []
    seen_ext: set[str] = set()

    for domain, url in ATTACK_URLS:
        resp, _ = resilient_http_get(client, url, use_cache=False, timeout=60.0)
        if resp is None:
            continue
        bundle = resp.json()
        objs = bundle.get("objects") or []

        mitigations_by_id: dict[str, tuple[str, str, str]] = {}
        mitigates_map: dict[str, list[str]] = defaultdict(list)

        for o in objs:
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            otype = o.get("type")
            if otype == "course-of-action":
                ext_id = ""
                for ref in o.get("external_references") or []:
                    if ref.get("external_id"):
                        ext_id = str(ref["external_id"])
                        break
                mitigations_by_id[o["id"]] = (ext_id, str(o.get("name") or ""), str(o.get("description") or ""))
            elif otype == "relationship" and o.get("relationship_type") == "mitigates":
                mitigates_map[str(o.get("target_ref") or "")].append(str(o.get("source_ref") or ""))

        for o in objs:
            if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            ext_id = ""
            ext_url = "https://attack.mitre.org/"
            for ref in o.get("external_references") or []:
                if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
                    ext_id = str(ref.get("external_id") or "")
                    ext_url = str(ref.get("url") or ext_url)
                    break
            if not ext_id:
                continue
            dedup_key = f"{domain}:{ext_id}"
            if dedup_key in seen_ext:
                continue
            seen_ext.add(dedup_key)

            name = str(o.get("name") or "").strip()
            tactics = [
                str(p.get("phase_name") or "").replace("-", " ").title()
                for p in (o.get("kill_chain_phases") or [])
                if p.get("phase_name")
            ]
            primary_tactic = tactics[0] if tactics else domain
            topic = f"ATT&CK / {primary_tactic}" if domain == "Enterprise" else f"ATT&CK {domain} / {primary_tactic}"

            platforms = ", ".join(str(p) for p in (o.get("x_mitre_platforms") or []))
            desc = str(o.get("description") or "").strip()
            detect = str(o.get("x_mitre_detection") or "").strip()
            mits: list[str] = []
            for m_ref in mitigates_map.get(o["id"], [])[:5]:
                if m_ref in mitigations_by_id:
                    mid, mname, _ = mitigations_by_id[m_ref]
                    mits.append(f"{mid} {mname}".strip())

            sections = [f"# {ext_id}: {name} ({domain})"]
            if tactics:
                sections.append(f"Tactics: {', '.join(tactics)}")
            if platforms:
                sections.append(f"Platforms: {platforms}")
            if desc:
                sections.append(desc[:1400])
            if detect:
                sections.append("## Detection\n" + detect[:600])
            if mits:
                sections.append("## Mitigations\n- " + "\n- ".join(mits))

            body = _truncate_clean("\n\n".join(sections), MAX_CHUNK_CHARS)
            if len(body) < 80:
                continue
            cls = classify_technique(topic, f"{ext_id}: {name}", body[:400], source=source)
            rows.append((source, topic, cls, f"{ext_id}: {name}", body, ext_url))

    return rows


# ---------------------------------------------------------------------------
# 2. MITRE CWE (Official XML ZIP, defusedxml)
# ---------------------------------------------------------------------------
def _xml_text(elem: Element | None) -> str:
    if elem is None:
        return ""
    return re.sub(r"\s+", " ", "".join(elem.itertext())).strip()


def _parse_mitre_cwe_xml(raw_xml: bytes) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "MITRE-CWE"
    root = _safe_xml_fromstring(raw_xml)
    ns_match = re.match(r"\{([^}]+)\}", root.tag)
    ns = f"{{{ns_match.group(1)}}}" if ns_match else ""

    class_names = {cid: cname for cid, cname, _ in CLASSES}
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    for w in root.findall(f".//{ns}Weaknesses/{ns}Weakness"):
        status = (w.attrib.get("Status") or "").lower()
        if status in ("deprecated", "obsolete"):
            continue
        wid = w.attrib.get("ID", "").strip()
        name = w.attrib.get("Name", "").strip()
        if not wid or not name:
            continue

        desc = _xml_text(w.find(f"{ns}Description"))
        ext_desc = _xml_text(w.find(f"{ns}Extended_Description"))

        conseqs: list[str] = []
        for c in w.findall(f"{ns}Common_Consequences/{ns}Consequence")[:4]:
            scopes = ", ".join(_xml_text(s) for s in c.findall(f"{ns}Scope") if _xml_text(s))
            impacts = ", ".join(_xml_text(i) for i in c.findall(f"{ns}Impact") if _xml_text(i))
            if scopes or impacts:
                conseqs.append(f"{scopes}: {impacts}".strip(": "))

        detects: list[str] = []
        for d in w.findall(f"{ns}Detection_Methods/{ns}Detection_Method")[:3]:
            m = _xml_text(d.find(f"{ns}Method"))
            dd = _xml_text(d.find(f"{ns}Description"))[:220]
            if m or dd:
                detects.append(f"{m}: {dd}".strip(": "))

        mits: list[str] = []
        for m in w.findall(f"{ns}Potential_Mitigations/{ns}Mitigation")[:4]:
            ph = ", ".join(_xml_text(p) for p in m.findall(f"{ns}Phase") if _xml_text(p))
            md = _xml_text(m.find(f"{ns}Description"))[:260]
            if md:
                mits.append(f"[{ph}] {md}" if ph else md)

        capecs = [
            f"CAPEC-{ap.attrib['CAPEC_ID']}"
            for ap in w.findall(f"{ns}Related_Attack_Patterns/{ns}Related_Attack_Pattern")
            if ap.attrib.get("CAPEC_ID")
        ][:10]

        parts = [f"# CWE-{wid}: {name}"]
        if desc:
            parts.append(desc)
        if ext_desc:
            parts.append(ext_desc[:700])
        if conseqs:
            parts.append("## Consequences\n- " + "\n- ".join(conseqs))
        if detects:
            parts.append("## Detection\n- " + "\n- ".join(detects))
        if mits:
            parts.append("## Mitigations\n- " + "\n- ".join(mits))
        if capecs:
            parts.append("Related CAPEC: " + ", ".join(capecs))

        body = _truncate_clean("\n\n".join(parts), MAX_CHUNK_CHARS)
        if len(body) < 80:
            continue
        cls = class_for_cwe(f"CWE-{wid}") or classify_technique(
            "MITRE-CWE", f"CWE-{wid}: {name}", body[:400], source=source
        )
        topic = f"CWE / {class_names[cls]}" if cls and cls in class_names else "CWE / General Weaknesses"
        url = f"https://cwe.mitre.org/data/definitions/{wid}.html"
        rows.append((source, topic, cls, f"CWE-{wid}: {name}", body, url))

    return rows


def _fetch_mitre_cwe(
    client: httpx.Client,
    *,
    conn: sqlite3.Connection | None = None,
    use_cache: bool = True,
) -> tuple[list[tuple[str, str, str | None, str, str, str]], httpx.Response | None, bool]:
    resp, not_mod = resilient_http_get(
        client, CWE_ZIP_URL, conn=conn, cache_key="lateral:mitre_cwe", use_cache=use_cache, timeout=60.0
    )
    if not_mod or resp is None:
        return [], None, True

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        xml_infos = [i for i in zf.infolist() if not i.is_dir() and i.filename.endswith(".xml")]
        if not xml_infos:
            return [], resp, False
        raw_xml = read_zip_member_bounded(
            zf, xml_infos[0], max_entry_bytes=MAX_CWE_XML_BYTES, remaining_total=MAX_CWE_XML_BYTES
        )

    return _parse_mitre_cwe_xml(raw_xml), resp, False


# ---------------------------------------------------------------------------
# 3. MITRE CAPEC (Official XML, defusedxml, FIXED `<Entry_ID>` child parsing!)
# ---------------------------------------------------------------------------
def _parse_mitre_capec_xml(raw_xml: bytes) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "MITRE-CAPEC"
    root = _safe_xml_fromstring(raw_xml)
    ns_match = re.match(r"\{([^}]+)\}", root.tag)
    ns = f"{{{ns_match.group(1)}}}" if ns_match else ""
    class_names = {cid: cname for cid, cname, _ in CLASSES}
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    for ap in root.findall(f".//{ns}Attack_Patterns/{ns}Attack_Pattern"):
        status = (ap.attrib.get("Status") or "").lower()
        if status in ("deprecated", "obsolete"):
            continue
        aid = ap.attrib.get("ID", "").strip()
        name = ap.attrib.get("Name", "").strip()
        if not aid or not name:
            continue

        desc = _xml_text(ap.find(f"{ns}Description"))
        likelihood = _xml_text(ap.find(f"{ns}Likelihood_Of_Attack"))
        severity = _xml_text(ap.find(f"{ns}Typical_Severity"))
        prereqs = [_xml_text(p)[:200] for p in ap.findall(f"{ns}Prerequisites/{ns}Prerequisite")[:3] if _xml_text(p)]

        steps: list[str] = []
        for st in ap.findall(f"{ns}Execution_Flow/{ns}Attack_Step")[:5]:
            phase = _xml_text(st.find(f"{ns}Phase"))
            sdesc = _xml_text(st.find(f"{ns}Description"))[:220]
            if sdesc:
                steps.append(f"[{phase}] {sdesc}" if phase else sdesc)

        mits = [_xml_text(m)[:240] for m in ap.findall(f"{ns}Mitigations/{ns}Mitigation")[:4] if _xml_text(m)]
        cwes = [
            f"CWE-{rw.attrib['CWE_ID']}"
            for rw in ap.findall(f"{ns}Related_Weaknesses/{ns}Related_Weakness")
            if rw.attrib.get("CWE_ID")
        ][:10]

        # FIX: In MITRE CAPEC XML, `<Entry_ID>` is a child element under `<Taxonomy_Mapping>`
        # (with attribute fallback for older synthetic fixtures).
        attack_links: list[str] = []
        for tm in ap.findall(f"{ns}Taxonomy_Mappings/{ns}Taxonomy_Mapping"):
            if "attack" not in (tm.attrib.get("Taxonomy_Name") or "").lower():
                continue
            eid = _xml_text(tm.find(f"{ns}Entry_ID")) or (tm.attrib.get("Entry_ID") or "").strip()
            if eid:
                norm_id = eid.upper() if eid.upper().startswith("T") else f"T{eid}"
                if norm_id not in attack_links:
                    attack_links.append(norm_id)
        attack_links = attack_links[:10]

        parts = [f"# CAPEC-{aid}: {name}"]
        meta_bits = [b for b in (f"Severity: {severity}" if severity else "", f"Likelihood: {likelihood}" if likelihood else "") if b]
        if meta_bits:
            parts.append(" | ".join(meta_bits))
        if desc:
            parts.append(desc[:900])
        if prereqs:
            parts.append("## Prerequisites\n- " + "\n- ".join(prereqs))
        if steps:
            parts.append("## Execution Flow\n- " + "\n- ".join(steps))
        if mits:
            parts.append("## Mitigations\n- " + "\n- ".join(mits))
        if cwes:
            parts.append("Related CWE: " + ", ".join(cwes))
        if attack_links:
            parts.append("Related ATT&CK: " + ", ".join(attack_links))

        body = _truncate_clean("\n\n".join(parts), MAX_CHUNK_CHARS)
        if len(body) < 80:
            continue
        cls = next((class_for_cwe(cw) for cw in cwes if class_for_cwe(cw)), None) or classify_technique(
            "MITRE-CAPEC", f"CAPEC-{aid}: {name}", body[:400], source=source
        )
        topic = f"CAPEC / {class_names[cls]}" if cls and cls in class_names else "CAPEC / Attack Patterns"
        url = f"https://capec.mitre.org/data/attack_patterns/{aid}.html"
        rows.append((source, topic, cls, f"CAPEC-{aid}: {name}", body, url))

    return rows


def _fetch_mitre_capec(
    client: httpx.Client,
    *,
    conn: sqlite3.Connection | None = None,
    use_cache: bool = True,
) -> tuple[list[tuple[str, str, str | None, str, str, str]], httpx.Response | None, bool]:
    resp, not_mod = resilient_http_get(
        client, CAPEC_XML_URL, conn=conn, cache_key="lateral:mitre_capec", use_cache=use_cache, timeout=60.0
    )
    if not_mod or resp is None:
        return [], None, True
    return _parse_mitre_capec_xml(resp.content), resp, False


# ---------------------------------------------------------------------------
# 4. OWASP CheatSheetSeries (sparse `cheatsheets/`)
# ---------------------------------------------------------------------------
def _fetch_owasp_cheatsheets(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "OWASP-CheatSheets"
    work = tmp_root / "owasp-cheatsheets"
    _git_sparse_clone(OWASP_CS_REPO, work, ("cheatsheets",))
    cs_dir = work / "cheatsheets"
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    for md in sorted(cs_dir.glob("*.md")):
        stem = md.stem.replace("_Cheat_Sheet", "").replace("_", " ").strip()
        raw = md.read_text(encoding="utf-8", errors="replace")
        chunks = chunk_markdown_fence_aware(raw, fallback_path=stem, max_chars=MAX_CHUNK_CHARS, min_chars=120, max_chunks=7)
        if not chunks:
            continue
        cls = classify_technique(f"OWASP CheatSheet / {stem}", stem, chunks[0][2][:400], source=source)
        topic = f"OWASP CheatSheet / {stem}"
        base_url = f"{OWASP_CS_REPO}/blob/master/cheatsheets/{urllib.parse.quote(md.name)}"
        for sec_path, anchor, body in chunks:
            url = f"{base_url}#{anchor}" if anchor else base_url
            row_cls = cls or classify_technique(topic, sec_path, body[:400], source=source)
            rows.append((source, topic, row_cls, sec_path, body, url))
    return rows


# ---------------------------------------------------------------------------
# 5. OWASP WSTG (sparse `document/`)
# ---------------------------------------------------------------------------
def _fetch_owasp_wstg(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "OWASP-WSTG"
    work = tmp_root / "owasp-wstg"
    _git_sparse_clone(OWASP_WSTG_REPO, work, ("document",))
    doc_dir = work / "document"
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    test_dirs = [
        d
        for d in sorted(doc_dir.iterdir())
        if d.is_dir() and re.match(r"^(?:0[5-9]|1[0-7])-|4-Web_Application_Security_Testing", d.name)
    ]

    for cat_dir in test_dirs:
        cat_label = re.sub(r"^\d+-", "", cat_dir.name).replace("_", " ").strip()
        topic = f"WSTG / {cat_label}"
        for md in sorted(cat_dir.rglob("*.md")):
            if md.name.lower() == "readme.md":
                continue
            rel = md.relative_to(work).as_posix()
            raw = md.read_text(encoding="utf-8", errors="replace")
            wstg_m = _WSTG_ID_RE.search(raw[:4096])
            wstg_id = wstg_m.group(0) if wstg_m else None
            title_stem = md.stem.replace("_", " ").strip()
            chunks = chunk_markdown_fence_aware(
                raw, fallback_path=title_stem, max_chars=MAX_CHUNK_CHARS, min_chars=140, max_chunks=5
            )
            if not chunks:
                continue
            cls = classify_technique(topic, title_stem, chunks[0][2][:400], source=source)
            base_url = f"{OWASP_WSTG_REPO}/blob/master/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
            for sec_path, anchor, body in chunks:
                url = f"{base_url}#{anchor}" if anchor else base_url
                path_label = title_stem if sec_path == title_stem else f"{title_stem} > {sec_path}"
                if wstg_id and wstg_id not in path_label:
                    path_label = f"{wstg_id}: {path_label}"
                if wstg_id and wstg_id not in body:
                    body = f"ID: {wstg_id}\n\n{body}"
                row_cls = cls or classify_technique(topic, path_label, body[:400], source=source)
                rows.append((source, topic, row_cls, path_label, body, url))
    return rows


# ---------------------------------------------------------------------------
# 6. GTFOBins (`_gtfobins/*`)
# ---------------------------------------------------------------------------
def _gtfobins_topic_and_class(funcs: list[str]) -> tuple[str, str]:
    fset = {f.lower() for f in funcs}
    if fset & {"sudo", "suid", "limited-suid", "capabilities"}:
        return "GTFOBins / Privilege Escalation (SUID/Sudo)", "ACL"
    if fset & {"shell", "command", "reverse-shell", "bind-shell", "non-interactive-reverse-shell", "non-interactive-bind-shell"}:
        return "GTFOBins / Shell & Command Execution", "RCE"
    if fset & {"file-read", "file-write", "file-download", "file-upload"}:
        return "GTFOBins / File Read, Write & Transfer", "TRAV"
    return "GTFOBins / Living-off-the-Land Primitives", "ACL"


def _fetch_gtfobins(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "GTFOBins"
    work = tmp_root / "gtfobins"
    _git_sparse_clone(GTFOBINS_REPO, work, ("_gtfobins",))
    gdir = work / "_gtfobins"
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    for f in sorted(gdir.iterdir()):
        if not f.is_file() or f.name.startswith("."):
            continue
        raw = f.read_text(encoding="utf-8", errors="replace")
        yaml_body = raw
        if raw.startswith("---"):
            parts = raw.split("---", 2)
            if len(parts) >= 2:
                yaml_body = parts[1]
        try:
            doc = yaml.safe_load(yaml_body)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        funcs = doc.get("functions")
        if not isinstance(funcs, dict) or not funcs:
            continue

        bin_name = f.stem
        fn_names = [str(k) for k in funcs.keys()]
        lines = [f"# GTFOBins: `{bin_name}`"]
        if doc.get("description"):
            lines.append(str(doc["description"]).strip())
        lines.append(f"Functions: {', '.join(fn_names)}")

        for fname, entries in funcs.items():
            if not isinstance(entries, list):
                continue
            lines.append(f"## {fname}")
            for ent in entries[:3]:
                if not isinstance(ent, dict):
                    continue
                if ent.get("description"):
                    lines.append(str(ent["description"]).strip())
                ctxs = ent.get("contexts")
                if isinstance(ctxs, dict) and ctxs:
                    lines.append(f"Contexts: {', '.join(str(c) for c in ctxs.keys())}")
                if ent.get("code"):
                    lines.append("```sh\n" + str(ent["code"]).strip() + "\n```")

        body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
        topic, cls = _gtfobins_topic_and_class(fn_names)
        url = f"https://gtfobins.github.io/gtfobins/{urllib.parse.quote(bin_name)}/"
        rows.append((source, topic, cls, f"{bin_name} ({', '.join(fn_names[:6])})", body, url))
    return rows


# ---------------------------------------------------------------------------
# 7. LOLBAS (`yml/**/*.yml`)
# ---------------------------------------------------------------------------
def _fetch_lolbas(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "LOLBAS"
    work = tmp_root / "lolbas"
    _git_sparse_clone(LOLBAS_REPO, work, ("yml",))
    ydir = work / "yml"
    rows: list[tuple[str, str, str | None, str, str, str]] = []

    for yf in sorted(ydir.rglob("*.yml")):
        try:
            doc = yaml.safe_load(yf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not doc.get("Name"):
            continue

        name = str(doc["Name"]).strip()
        folder = yf.parent.name
        desc = str(doc.get("Description") or "").strip()
        cmds = doc.get("Commands") if isinstance(doc.get("Commands"), list) else []
        cats = sorted({str(c.get("Category")) for c in cmds if isinstance(c, dict) and c.get("Category")})
        mitres = sorted({str(c.get("MitreID")) for c in cmds if isinstance(c, dict) and c.get("MitreID")})

        lines = [f"# LOLBAS: `{name}` ({folder})"]
        if desc:
            lines.append(desc)
        if cats:
            lines.append(f"Categories: {', '.join(cats)}")
        if mitres:
            lines.append(f"ATT&CK: {', '.join(mitres)}")
        for c in cmds[:6]:
            if not isinstance(c, dict):
                continue
            hdr = " | ".join(x for x in (str(c.get("Category") or ""), str(c.get("Privileges") or ""), str(c.get("MitreID") or "")) if x)
            if hdr:
                lines.append(f"## {hdr}")
            if c.get("Description"):
                lines.append(str(c["Description"]).strip())
            if c.get("Command"):
                lines.append("```cmd\n" + str(c["Command"]).strip() + "\n```")

        body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
        topic = f"LOLBAS / {folder}"
        cls = infer_class_id(name, desc, " ".join(cats)) or "RCE"
        rel = yf.relative_to(work).as_posix()
        url = f"{LOLBAS_REPO}/blob/master/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
        rows.append((source, topic, cls, f"{name} ({', '.join(cats[:4])})" if cats else name, body, url))
    return rows


# ---------------------------------------------------------------------------
# 8. HackTricks (sparse clone of high-signal `.md` subdirs)
# ---------------------------------------------------------------------------
def _fetch_hacktricks(tmp_root: Path, max_total_rows: int = 2000) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "HackTricks"
    work = tmp_root / "hacktricks"
    _git_sparse_clone(HACKTRICKS_REPO, work, HACKTRICKS_SPARSE_DIRS)

    dir_meta = (
        ("src/pentesting-web", "HackTricks / Pentesting Web", 950),
        ("src/network-services-pentesting", "HackTricks / Network Services", 450),
        ("src/linux-hardening", "HackTricks / Linux Hardening & PrivEsc", 280),
        ("src/windows-hardening", "HackTricks / Windows Hardening & PrivEsc", 240),
        ("src/AI", "HackTricks / AI Security", 80),
    )

    rows: list[tuple[str, str, str | None, str, str, str]] = []
    for rel_root, topic, cap in dir_meta:
        sub_dir = work / rel_root
        if not sub_dir.exists():
            continue
        dir_rows = 0
        md_files = sorted(
            p
            for p in sub_dir.rglob("*.md")
            if p.is_file()
            and p.name.lower() not in ("summary.md",)
            and "/images/" not in p.as_posix().lower()
            and p.stat().st_size >= 350
        )
        for md in md_files:
            if dir_rows >= cap or len(rows) >= max_total_rows:
                break
            rel = md.relative_to(work).as_posix()
            raw = md.read_text(encoding="utf-8", errors="replace")
            sub_rel = md.relative_to(sub_dir).with_suffix("").as_posix()
            if sub_rel.lower().endswith("/readme"):
                sub_rel = sub_rel[:-7]
            guide_name = sub_rel.replace("/", " / ").replace("-", " ").replace("_", " ").strip() or topic
            chunks = chunk_markdown_fence_aware(
                raw, fallback_path=guide_name, max_chars=MAX_CHUNK_CHARS, min_chars=180, max_chunks=4
            )
            if not chunks:
                continue
            cls = classify_technique(topic, guide_name, chunks[0][2][:400], source=source)
            base_url = f"{HACKTRICKS_REPO}/blob/master/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
            for sec_path, anchor, body in chunks:
                if dir_rows >= cap or len(rows) >= max_total_rows:
                    break
                url = f"{base_url}#{anchor}" if anchor else base_url
                full_path = guide_name if sec_path == guide_name else f"{guide_name} > {sec_path}"
                row_cls = cls or classify_technique(topic, full_path, body[:400], source=source)
                rows.append((source, topic, row_cls, full_path, body, url))
                dir_rows += 1
    return rows


# ---------------------------------------------------------------------------
# 9. SigmaHQ Detection Rules
# ---------------------------------------------------------------------------
def _fetch_sigmahq(tmp_root: Path, max_total_rows: int = 1200) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "SigmaHQ"
    work = tmp_root / "sigmahq"
    _git_sparse_clone(SIGMA_REPO, work, SIGMA_SPARSE_DIRS)

    level_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    candidates: list[tuple[int, str, str | None, str, str, str]] = []

    for rel_root in SIGMA_SPARSE_DIRS:
        domain = rel_root.split("/", 1)[1].title()
        sdir = work / rel_root
        if not sdir.exists():
            continue
        for yf in sorted(sdir.rglob("*.yml")):
            try:
                doc = yaml.safe_load(yf.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(doc, dict) or not doc.get("title") or not doc.get("detection"):
                continue

            level = str(doc.get("level") or "medium").strip().lower()
            if level not in ("critical", "high") and not (level == "medium" and domain in ("Web", "Cloud")):
                continue

            title = str(doc["title"]).strip()
            desc = str(doc.get("description") or "").strip()
            status = str(doc.get("status") or "").strip()
            logsource = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
            ls_str = ", ".join(f"{k}={v}" for k, v in logsource.items() if v)
            tags = [str(t) for t in (doc.get("tags") or []) if t]
            fps = [str(f) for f in (doc.get("falsepositives") or []) if f][:3]
            det_yaml = yaml.safe_dump(doc.get("detection"), sort_keys=False, default_flow_style=False)[:1100].strip()

            lines = [f"# Sigma [{level.upper()}]: {title}"]
            meta_line = " | ".join(x for x in (f"Domain: {domain}", f"Status: {status}" if status else "", f"Logsource: {ls_str}" if ls_str else "") if x)
            if meta_line:
                lines.append(meta_line)
            if desc:
                lines.append(desc)
            if tags:
                lines.append("Tags: " + ", ".join(tags[:12]))
            lines.append("## Detection Logic\n```yaml\n" + det_yaml + "\n```")
            if fps:
                lines.append("False Positives: " + "; ".join(fps))

            body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
            cls = classify_technique(f"Sigma / {domain}", f"{title} {' '.join(tags)}", body[:400], source=source)
            rel = yf.relative_to(work).as_posix()
            url = f"{SIGMA_REPO}/blob/master/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
            candidates.append((level_rank.get(level, 0), f"Sigma / {domain}", cls, f"[{level}] {title}", body, url))

    candidates.sort(key=lambda x: (-x[0], x[1], x[3]))
    return [(source, topic, cls, path, body, url) for _, topic, cls, path, body, url in candidates[:max_total_rows]]


# ---------------------------------------------------------------------------
# 10. Exploit-DB
# ---------------------------------------------------------------------------
def _fetch_exploitdb(
    client: httpx.Client,
    known_cves: set[str],
    *,
    conn: sqlite3.Connection | None = None,
    use_cache: bool = True,
    max_supplemental: int = 800,
) -> tuple[list[tuple[str, str, str | None, str, str, str]], httpx.Response | None, bool]:
    source = "Exploit-DB"
    csv_text: str | None = None
    last_resp: httpx.Response | None = None
    last_err: Exception | None = None
    for url in EXPLOITDB_URLS:
        try:
            r, not_mod = resilient_http_get(
                client, url, conn=conn, cache_key="lateral:exploitdb", use_cache=use_cache, timeout=60.0
            )
            if not_mod:
                return [], None, True
            if r is not None:
                csv_text = r.text
                last_resp = r
                break
        except Exception as exc:
            last_err = exc
    if csv_text is None:
        raise RuntimeError(f"Failed to download Exploit-DB CSV: {last_err}")

    matched_rows: list[tuple[str, str, str | None, str, str, str]] = []
    supp_candidates: list[tuple[str, tuple[str, str, str | None, str, str, str]]] = []

    type_topic = {
        "webapps": "Exploit-DB / WebApps",
        "remote": "Exploit-DB / Remote",
        "local": "Exploit-DB / Local & PrivEsc",
        "dos": "Exploit-DB / DoS",
        "shellcode": "Exploit-DB / Shellcode",
    }

    reader = csv.DictReader(io.StringIO(csv_text))
    for rec in reader:
        edb_id = (rec.get("id") or "").strip()
        desc = (rec.get("description") or "").strip()
        if not edb_id.isdigit() or not desc:
            continue
        etype = (rec.get("type") or "").strip().lower()
        platform = (rec.get("platform") or "").strip()
        verified = (rec.get("verified") or "").strip() == "1"
        pub = (rec.get("date_published") or "").strip()
        author = (rec.get("author") or "").strip()
        codes = (rec.get("codes") or "").strip()
        fpath = (rec.get("file") or "").strip()
        cves = sorted({m.upper() for m in _CVE_RE.findall(codes)})
        matched_cves = [c for c in cves if c in known_cves]

        is_cve_match = bool(matched_cves)
        is_supp = (not is_cve_match) and verified and etype in ("webapps", "remote") and pub >= "2019-01-01"
        if not is_cve_match and not is_supp:
            continue

        topic = type_topic.get(etype, "Exploit-DB / Exploits")
        cls = classify_technique(topic, f"{desc} {platform}", rec.get("tags") or "", source=source)
        lines = [
            f"# EDB-{edb_id}: {desc}",
            f"Type: {etype or 'unknown'} | Platform: {platform or 'unknown'} | Verified: {'Yes' if verified else 'No'} | Published: {pub or 'n/a'}",
        ]
        if matched_cves:
            lines.append("Matched Boresight CVEs: " + ", ".join(matched_cves))
        elif cves:
            lines.append("CVEs: " + ", ".join(cves))
        if author:
            lines.append(f"Author: {author}")
        if fpath:
            lines.append(f"Exploit-DB Path: `{fpath}`")
        if rec.get("tags"):
            lines.append(f"Tags: {rec['tags']}")
        if rec.get("source_url"):
            lines.append(f"Reference: {rec['source_url']}")

        body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
        row = (
            source,
            topic,
            cls,
            f"EDB-{edb_id}: {desc[:120]}",
            body,
            f"https://www.exploit-db.com/exploits/{edb_id}",
        )
        if is_cve_match:
            matched_rows.append(row)
        else:
            supp_candidates.append((pub, row))

    supp_candidates.sort(key=lambda x: x[0], reverse=True)
    return matched_rows + [r for _, r in supp_candidates[:max_supplemental]], last_resp, False


# ---------------------------------------------------------------------------
# 11-16. Opt-In Extended Profile Corpora (Cloud, Blue, Full)
# ---------------------------------------------------------------------------
def _fetch_hacktricks_cloud(tmp_root: Path, max_total_rows: int = 1200) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "HackTricks-Cloud"
    work = tmp_root / "hacktricks-cloud"
    _git_sparse_clone(HACKTRICKS_CLOUD_REPO, work, HACKTRICKS_CLOUD_SPARSE_DIRS)

    rows: list[tuple[str, str, str | None, str, str, str]] = []
    for rel_root in HACKTRICKS_CLOUD_SPARSE_DIRS:
        sub_dir = work / rel_root
        if not sub_dir.exists():
            continue
        provider = rel_root.rsplit("/", 1)[-1].replace("-", " ").title()
        topic = f"HackTricks Cloud / {provider}"
        for md in sorted(sub_dir.rglob("*.md")):
            if len(rows) >= max_total_rows:
                break
            if not md.is_file() or md.name.lower() == "summary.md" or md.stat().st_size < 300:
                continue
            rel = md.relative_to(work).as_posix()
            raw = md.read_text(encoding="utf-8", errors="replace")
            guide = md.relative_to(sub_dir).with_suffix("").as_posix().replace("/", " / ").replace("-", " ").strip()
            chunks = chunk_markdown_fence_aware(raw, fallback_path=guide, max_chars=MAX_CHUNK_CHARS, min_chars=160, max_chunks=3)
            if not chunks:
                continue
            cls = infer_class_id(guide, provider, chunks[0][2][:400]) or "CONF"
            base_url = f"{HACKTRICKS_CLOUD_REPO}/blob/main/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
            for sec_path, anchor, body in chunks:
                if len(rows) >= max_total_rows:
                    break
                url = f"{base_url}#{anchor}" if anchor else base_url
                rows.append((source, topic, cls, f"{guide} > {sec_path}" if sec_path != guide else guide, body, url))
    return rows


def _fetch_stratus_red_team(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "Stratus-Red-Team"
    work = tmp_root / "stratus"
    _git_sparse_clone(STRATUS_REPO, work, ("docs/attack-techniques",))
    adir = work / "docs" / "attack-techniques"
    rows: list[tuple[str, str, str | None, str, str, str]] = []
    if not adir.exists():
        return rows
    for md in sorted(adir.rglob("*.md")):
        if md.name.lower() in ("index.md", "list.md", "readme.md"):
            continue
        rel = md.relative_to(work).as_posix()
        raw = md.read_text(encoding="utf-8", errors="replace")
        platform = md.parent.name.upper()
        stem = md.stem.replace("-", " ").strip()
        chunks = chunk_markdown_fence_aware(raw, fallback_path=stem, max_chars=MAX_CHUNK_CHARS, min_chars=140, max_chunks=3)
        if not chunks:
            continue
        cls = infer_class_id(stem, platform, chunks[0][2][:400]) or "ACL"
        topic = f"Stratus Red Team / {platform}"
        base_url = f"{STRATUS_REPO}/blob/main/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
        for sec_path, anchor, body in chunks:
            url = f"{base_url}#{anchor}" if anchor else base_url
            rows.append((source, topic, cls, f"{stem} > {sec_path}" if sec_path != stem else stem, body, url))
    return rows


def _fetch_cisa_csa(tmp_root: Path, max_rows: int = 400) -> list[tuple[str, str, str | None, str, str, str]]:
    source = "CISA-CSA"
    work = tmp_root / "cisa-csaf"
    _git_sparse_clone(CISA_CSAF_REPO, work, ("csaf_files/advisory/white",))
    adir = work / "csaf_files" / "advisory" / "white"
    rows: list[tuple[str, str, str | None, str, str, str]] = []
    if not adir.exists():
        return rows
    json_files = sorted(adir.rglob("*.json"), reverse=True)
    for jf in json_files:
        if len(rows) >= max_rows:
            break
        try:
            doc = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        dmeta = doc.get("document") if isinstance(doc.get("document"), dict) else {}
        title = str(dmeta.get("title") or jf.stem).strip()
        tracking = dmeta.get("tracking") if isinstance(dmeta.get("tracking"), dict) else {}
        adv_id = str(tracking.get("id") or jf.stem).strip()
        notes = [str(n.get("text") or "").strip() for n in (dmeta.get("notes") or []) if isinstance(n, dict) and n.get("text")]
        cves = sorted({str(v.get("cve")).upper() for v in (doc.get("vulnerabilities") or []) if isinstance(v, dict) and v.get("cve")})
        lines = [f"# {adv_id}: {title}"]
        if cves:
            lines.append("CVEs: " + ", ".join(cves[:15]))
        if notes:
            lines.append("\n\n".join(notes[:3])[:1600])
        body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
        if len(body) < 80:
            continue
        cls = infer_class_id(title, body[:500]) or "CONF"
        rel = jf.relative_to(work).as_posix()
        url = f"{CISA_CSAF_REPO}/blob/develop/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
        rows.append((source, "CISA / Cybersecurity Advisories", cls, f"{adv_id}: {title[:120]}", body, url))
    return rows


def _fetch_owasp_standards(tmp_root: Path) -> list[tuple[str, str, str | None, str, str, str]]:
    """Ingest openly licensed OWASP ASVS, OWASP API Security Top 10, and OWASP LLM Top 10."""
    source = "OWASP-Standards"
    rows: list[tuple[str, str, str | None, str, str, str]] = []
    specs = (
        ("asvs", OWASP_ASVS_REPO, ("5.0/en", "4.0/en"), "OWASP / ASVS"),
        ("api", OWASP_API_REPO, ("editions/2023/en",), "OWASP / API Security Top 10"),
        ("llm", OWASP_LLM_REPO, ("2_0_vulns",), "OWASP / LLM Top 10"),
    )
    for key, repo, sparse, topic in specs:
        work = tmp_root / f"owasp-{key}"
        try:
            _git_sparse_clone(repo, work, sparse)
        except Exception:
            continue
        for md in sorted(work.rglob("*.md")):
            if md.name.lower() in ("readme.md", "summary.md", "license.md") or md.stat().st_size < 250:
                continue
            rel = md.relative_to(work).as_posix()
            raw = md.read_text(encoding="utf-8", errors="replace")
            stem = md.stem.replace("-", " ").replace("_", " ").strip()
            chunks = chunk_markdown_fence_aware(raw, fallback_path=stem, max_chars=MAX_CHUNK_CHARS, min_chars=140, max_chunks=4)
            if not chunks:
                continue
            cls = infer_class_id(stem, chunks[0][2][:400])
            base_url = f"{repo}/blob/master/" + "/".join(urllib.parse.quote(s, safe="") for s in rel.split("/"))
            for sec_path, anchor, body in chunks:
                url = f"{base_url}#{anchor}" if anchor else base_url
                rows.append((source, topic, cls, f"{stem} > {sec_path}" if sec_path != stem else stem, body, url))
    return rows


def _fetch_metasploit_metadata(
    client: httpx.Client,
    known_cves: set[str],
    *,
    conn: sqlite3.Connection | None = None,
    use_cache: bool = True,
    max_rows: int = 1200,
) -> tuple[list[tuple[str, str, str | None, str, str, str]], httpx.Response | None, bool]:
    source = "Metasploit-Metadata"
    resp, not_mod = resilient_http_get(
        client,
        METASPLOIT_METADATA_URL,
        conn=conn,
        cache_key="lateral:metasploit_meta",
        use_cache=use_cache,
        timeout=60.0,
    )
    if not_mod or resp is None:
        return [], None, True
    data = resp.json()
    if not isinstance(data, dict):
        return [], resp, False

    matched: list[tuple[str, str, str | None, str, str, str]] = []
    supp: list[tuple[int, tuple[str, str, str | None, str, str, str]]] = []
    for mod_key, mod in sorted(data.items()):
        if not isinstance(mod, dict):
            continue
        fullname = str(mod.get("fullname") or mod_key).strip()
        name = str(mod.get("name") or fullname).strip()
        desc = str(mod.get("description") or "").strip()
        mtype = str(mod.get("type") or "exploit").strip()
        rank = int(mod.get("rank") or 0)
        refs = [str(r) for r in (mod.get("references") or []) if r]
        cves = sorted({m.upper() for r in refs for m in _CVE_RE.findall(r)})
        matched_cves = [c for c in cves if c in known_cves]
        if not matched_cves and (mtype != "exploit" or rank < 500):
            continue
        lines = [
            f"# Metasploit [{mtype}]: {name}",
            f"Module: `{fullname}` | Rank: {rank} | Disclosure: {mod.get('disclosure_date') or 'n/a'}",
        ]
        if matched_cves:
            lines.append("Matched Boresight CVEs: " + ", ".join(matched_cves))
        elif cves:
            lines.append("CVEs: " + ", ".join(cves))
        if desc:
            lines.append(desc[:1400])
        body = _truncate_clean("\n\n".join(lines), MAX_CHUNK_CHARS)
        cls = infer_class_id(name, desc[:400], fullname) or "RCE"
        row = (
            source,
            f"Metasploit / {mtype.title()}",
            cls,
            f"{fullname}: {name[:100]}",
            body,
            f"https://github.com/rapid7/metasploit-framework/blob/master/modules/{fullname}.rb",
        )
        if matched_cves:
            matched.append(row)
        else:
            supp.append((rank, row))

    supp.sort(key=lambda x: -x[0])
    return (matched + [r for _, r in supp])[:max_rows], resp, False


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
_GIT_SOURCE_REPOS: dict[str, str] = {
    "OWASP-CheatSheets": OWASP_CS_REPO,
    "OWASP-WSTG": OWASP_WSTG_REPO,
    "GTFOBins": GTFOBINS_REPO,
    "LOLBAS": LOLBAS_REPO,
    "HackTricks": HACKTRICKS_REPO,
    "SigmaHQ": SIGMA_REPO,
    "HackTricks-Cloud": HACKTRICKS_CLOUD_REPO,
    "Stratus-Red-Team": STRATUS_REPO,
    "CISA-CSA": CISA_CSAF_REPO,
}


def ingest_lateral(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    sources: list[str] | None = None,
    profile: str = "core",
    force: bool = False,
) -> dict[str, Any]:
    """Ingest selected lateral infosec sources (or profile: core|cloud|blue|full) incrementally."""
    if sources:
        selected = [s for s in ALL_LATERAL_SOURCES if s in sources]
    else:
        prof = profile.strip().lower()
        if prof not in LATERAL_PROFILES:
            raise ValueError(f"Unknown lateral profile {profile!r}; valid: {tuple(LATERAL_PROFILES.keys())}")
        selected = list(LATERAL_PROFILES[prof])
    if not selected:
        raise ValueError(f"No valid lateral sources selected; valid: {ALL_LATERAL_SOURCES}")

    conn = connect_db(db_path, init_schema=True)
    results: dict[str, Any] = {}
    errors: dict[str, str] = {}
    total_inserted = 0
    any_mutated = False

    tmp_ctx = tempfile.TemporaryDirectory(prefix="boresight-lateral-")
    tmp_root = Path(tmp_ctx.name)
    try:
        ensure_ingest_schema(conn)
        known_cves = {r[0].upper() for r in conn.execute("SELECT id FROM cves").fetchall()}

        with httpx.Client(timeout=45.0, follow_redirects=True, headers={"User-Agent": USER_AGENT}) as client:
            for src_name in selected:
                print(f"[lateral] Checking & ingesting {src_name}...", flush=True)
                try:
                    if src_name == "Nuclei-Checks":
                        nc_res = ingest_nuclei_checks(db_path, force=force)
                        results[src_name] = nc_res
                        if not nc_res.get("not_modified"):
                            any_mutated = True
                            total_inserted += int(nc_res.get("rows") or 0)
                        continue

                    # Git ls-remote short-circuit for unchanged git-backed corpora
                    git_repo = _GIT_SOURCE_REPOS.get(src_name)
                    remote_sha: str | None = None
                    if git_repo:
                        unchanged, remote_sha = is_git_repo_unchanged(
                            conn,
                            f"lateral:{src_name}",
                            git_repo,
                            require_rows_sql="SELECT COUNT(*) FROM techniques WHERE source = ?",
                            require_rows_params=(src_name,),
                            force=force,
                        )
                        if unchanged:
                            cur_cnt = int(
                                conn.execute(
                                    "SELECT COUNT(*) FROM techniques WHERE source = ?", (src_name,)
                                ).fetchone()[0]
                            )
                            results[src_name] = {"rows": cur_cnt, "not_modified": True, "git_sha": remote_sha}
                            print(f"  -> {src_name}: unchanged at {remote_sha[:10]} ({cur_cnt} rows)", flush=True)
                            continue

                    has_rows = int(
                        conn.execute("SELECT COUNT(*) FROM techniques WHERE source = ?", (src_name,)).fetchone()[0]
                    ) > 0
                    use_http_cache = (not force) and has_rows

                    with track_fetch_run(conn, f"lateral:{src_name}", config={"source": src_name, "profile": profile}) as run:
                        http_resp: httpx.Response | None = None
                        http_cache_key: str | None = None
                        not_mod = False

                        if src_name == "MITRE-ATTACK":
                            rows = _fetch_mitre_attack(client)
                        elif src_name == "MITRE-CWE":
                            rows, http_resp, not_mod = _fetch_mitre_cwe(client, conn=conn, use_cache=use_http_cache)
                            http_cache_key = "lateral:mitre_cwe"
                        elif src_name == "MITRE-CAPEC":
                            rows, http_resp, not_mod = _fetch_mitre_capec(client, conn=conn, use_cache=use_http_cache)
                            http_cache_key = "lateral:mitre_capec"
                        elif src_name == "OWASP-CheatSheets":
                            rows = _fetch_owasp_cheatsheets(tmp_root)
                        elif src_name == "OWASP-WSTG":
                            rows = _fetch_owasp_wstg(tmp_root)
                        elif src_name == "GTFOBins":
                            rows = _fetch_gtfobins(tmp_root)
                        elif src_name == "LOLBAS":
                            rows = _fetch_lolbas(tmp_root)
                        elif src_name == "HackTricks":
                            rows = _fetch_hacktricks(tmp_root)
                        elif src_name == "SigmaHQ":
                            rows = _fetch_sigmahq(tmp_root)
                        elif src_name == "Exploit-DB":
                            rows, http_resp, not_mod = _fetch_exploitdb(
                                client, known_cves, conn=conn, use_cache=use_http_cache
                            )
                            http_cache_key = "lateral:exploitdb"
                        elif src_name == "HackTricks-Cloud":
                            rows = _fetch_hacktricks_cloud(tmp_root)
                        elif src_name == "Stratus-Red-Team":
                            rows = _fetch_stratus_red_team(tmp_root)
                        elif src_name == "CISA-CSA":
                            rows = _fetch_cisa_csa(tmp_root)
                        elif src_name == "OWASP-Standards":
                            rows = _fetch_owasp_standards(tmp_root)
                        elif src_name == "Metasploit-Metadata":
                            rows, http_resp, not_mod = _fetch_metasploit_metadata(
                                client, known_cves, conn=conn, use_cache=use_http_cache
                            )
                            http_cache_key = "lateral:metasploit_meta"
                        else:
                            continue

                        if not_mod:
                            cur_cnt = int(
                                conn.execute(
                                    "SELECT COUNT(*) FROM techniques WHERE source = ?", (src_name,)
                                ).fetchone()[0]
                            )
                            results[src_name] = {"rows": cur_cnt, "not_modified": True}
                            print(f"  -> {src_name}: 304 Not Modified ({cur_cnt} rows)", flush=True)
                            continue

                        sync_stats = _replace_source_rows(conn, src_name, rows, run)
                        if git_repo:
                            save_git_head(conn, f"lateral:{src_name}", remote_sha)
                        if http_resp is not None and http_cache_key:
                            save_http_cache_headers(conn, http_cache_key, http_resp)

                        topics = len({r[1] for r in rows})
                        with_cls = sum(1 for r in rows if r[2] is not None)
                        results[src_name] = {
                            "rows": sync_stats["total"],
                            "topics": topics,
                            "with_class_id": with_cls,
                            "sync": sync_stats,
                        }
                        if sync_stats["inserted"] or sync_stats["updated"] or sync_stats["deleted"]:
                            any_mutated = True
                        total_inserted += sync_stats["total"]
                        print(
                            f"  -> {src_name}: {sync_stats['total']} rows "
                            f"(+{sync_stats['inserted']} ~{sync_stats['updated']} ={sync_stats['unchanged']} -{sync_stats['deleted']})",
                            flush=True,
                        )
                except Exception as exc:
                    msg = f"{type(exc).__name__}: {exc}"
                    errors[src_name] = msg
                    print(f"  !! {src_name} FAILED (continuing): {msg}", flush=True)

        # Materialize normalized graph edges (`cwe<->capec`, `capec->attack`, `sigma->attack`, `exploitdb->cve`, etc.)
        entity_links_summary = materialize_entity_links(conn)

        # Also materialize Metasploit -> CVE links if Metasploit-Metadata is present
        msf_links: list[tuple[str, str, str, str, str, float]] = []
        for r in conn.execute(
            "SELECT id, path, text FROM techniques WHERE source = 'Metasploit-Metadata'"
        ).fetchall():
            for cv in set(_CVE_RE.findall(str(r["text"] or ""))):
                msf_links.append(("metasploit", str(r["id"]), "exploits_cve", "cve", cv.upper(), 1.0))
        if msf_links:
            entity_links_summary["Metasploit-Metadata"] = sync_entity_links_for_source(
                conn, "Metasploit-Metadata", msf_links
            )

        if any_mutated:
            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "lateral_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        integrity = verify_db_integrity(conn)
        by_source = [
            dict(r)
            for r in conn.execute(
                "SELECT source, COUNT(*) AS entries, COUNT(DISTINCT topic) AS topics FROM techniques GROUP BY source ORDER BY entries DESC"
            ).fetchall()
        ]
        db_file = Path(db_path)
        wal_file = Path(str(db_file) + "-wal")
        db_mib = round((db_file.stat().st_size + (wal_file.stat().st_size if wal_file.exists() else 0)) / 1048576, 2)

        return {
            "profile": profile,
            "inserted_this_run": total_inserted,
            "any_mutated": any_mutated,
            "per_source": results,
            "errors": errors,
            "entity_links": entity_links_summary,
            "techniques_by_source": by_source,
            "techniques_total": sum(x["entries"] for x in by_source),
            "db_mib": db_mib,
            "integrity": integrity,
        }
    finally:
        conn.close()
        tmp_ctx.cleanup()
