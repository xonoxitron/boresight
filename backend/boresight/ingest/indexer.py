"""Taxonomy classifier, fence-aware body+summary chunker with dedup/fragment merging,
18 defense bypass tagger, cross-report ref extractor, CVSS/CWE normalizers, and
incremental `sections` + `entity_links` indexer.

Imports canonical taxonomy & defence rules from `boresight.core.{taxonomy,defences}`
so `core` and `ingest` stay in permanent 100% parity with zero drift.
"""

from __future__ import annotations

import inspect
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from ..core import defences as _core_defences
from ..core import taxonomy as _core_taxonomy
from ._db import (
    DEFAULT_DB_PATH,
    connect_db,
    ensure_ingest_schema,
    set_meta,
    sync_entity_links_for_source,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# 1. Vulnerability Taxonomy (canonical parity with boresight.core.taxonomy)
# ---------------------------------------------------------------------------
CLASSES: list[tuple[str, str, re.Pattern[str]]] = [
    (c.id, c.name, c.match) for c in _core_taxonomy.CLASSES
]
TITLE_RULES: list[tuple[re.Pattern[str], str]] = _core_taxonomy.TITLE_RULES

_CORE_GUESS_ACCEPTS_BODY = (
    len(inspect.signature(_core_taxonomy.guess_weakness).parameters) >= 2
)

# Expanded MITRE CWE mapping for canonical HackerOne weakness names (NOT H1 weakness.id!).
_EXPANDED_WEAKNESS_TO_CWE: dict[str, str] = {
    "Cross-site Scripting (XSS) - Generic": "CWE-79",
    "Cross-site Scripting (XSS) - Stored": "CWE-79",
    "Cross-site Scripting (XSS) - Reflected": "CWE-79",
    "Cross-site Scripting (XSS) - DOM": "CWE-79",
    "Cross-Site Request Forgery (CSRF)": "CWE-352",
    "Server-Side Request Forgery (SSRF)": "CWE-918",
    "SQL Injection": "CWE-89",
    "Insecure Direct Object Reference (IDOR)": "CWE-639",
    "Path Traversal": "CWE-22",
    "Relative Path Traversal": "CWE-23",
    "OS Command Injection": "CWE-78",
    "Command Injection - Generic": "CWE-77",
    "Code Injection": "CWE-94",
    "Improper Control of Generation of Code ('Code Injection')": "CWE-94",
    "Open Redirect": "CWE-601",
    "Information Disclosure": "CWE-200",
    "Information Exposure Through an Error Message": "CWE-209",
    "Information Exposure Through Debug Information": "CWE-215",
    "Information Exposure Through Directory Listing": "CWE-548",
    "Information Exposure Through Sent Data": "CWE-201",
    "Information Exposure Through Query Strings in GET Request": "CWE-598",
    "Information Exposure Through Browser Caching": "CWE-525",
    "Information Exposure Through Timing Discrepancy": "CWE-208",
    "Information Exposure Through Log Files": "CWE-532",
    "Information Exposure Through Source Code": "CWE-540",
    "Privacy Violation": "CWE-359",
    "Exposure of Private Personal Information to an Unauthorized Actor": "CWE-359",
    "Improper Access Control - Generic": "CWE-284",
    "Improper Authentication - Generic": "CWE-287",
    "Authentication Bypass Using an Alternate Path or Channel": "CWE-288",
    "Authentication Bypass by Spoofing": "CWE-290",
    "Authentication Bypass by Primary Weakness": "CWE-305",
    "Improper Authorization": "CWE-285",
    "Missing Authorization": "CWE-862",
    "Incorrect Authorization": "CWE-863",
    "Privilege Escalation": "CWE-269",
    "Improper Privilege Management": "CWE-269",
    "Execution with Unnecessary Privileges": "CWE-250",
    "Incorrect Permission Assignment for Critical Resource": "CWE-732",
    "XML External Entities (XXE)": "CWE-611",
    "XML Injection": "CWE-91",
    "XML Entity Expansion": "CWE-776",
    "HTTP Request Smuggling": "CWE-444",
    "HTTP Response Splitting": "CWE-113",
    "CRLF Injection": "CWE-93",
    "LDAP Injection": "CWE-90",
    "XPath Injection": "CWE-643",
    "Resource Injection": "CWE-99",
    "Business Logic Errors": "CWE-840",
    "Race Condition": "CWE-362",
    "Time-of-check Time-of-use (TOCTOU) Race Condition": "CWE-367",
    "UI Redressing (Clickjacking)": "CWE-1021",
    "Uncontrolled Resource Consumption": "CWE-400",
    "Denial of Service": "CWE-400",
    "Allocation of Resources Without Limits or Throttling": "CWE-770",
    "Uncontrolled Recursion": "CWE-674",
    "Inefficient Regular Expression Complexity": "CWE-1333",
    "Improper Restriction of Authentication Attempts": "CWE-307",
    "Weak Password Recovery Mechanism for Forgotten Password": "CWE-640",
    "Password in Configuration File": "CWE-260",
    "Memory Corruption - Generic": "CWE-119",
    "Use After Free": "CWE-416",
    "Heap Overflow": "CWE-122",
    "Stack Overflow": "CWE-121",
    "Classic Buffer Overflow": "CWE-120",
    "Buffer Over-read": "CWE-126",
    "Buffer Under-read": "CWE-127",
    "Buffer Underflow": "CWE-124",
    "Out-of-bounds Read": "CWE-125",
    "Out-of-bounds Write": "CWE-787",
    "Off-by-one Error": "CWE-193",
    "Write-what-where Condition": "CWE-123",
    "Double Free": "CWE-415",
    "NULL Pointer Dereference": "CWE-476",
    "Integer Overflow": "CWE-190",
    "Integer Underflow": "CWE-191",
    "Use of Uninitialized Resource": "CWE-908",
    "Type Confusion": "CWE-843",
    "Use of Externally-Controlled Format String": "CWE-134",
    "Improper Null Termination": "CWE-170",
    "Deserialization of Untrusted Data": "CWE-502",
    "Session Fixation": "CWE-384",
    "Insufficient Session Expiration": "CWE-613",
    "Missing Encryption of Sensitive Data": "CWE-311",
    "Cleartext Storage of Sensitive Information": "CWE-312",
    "Cleartext Transmission of Sensitive Information": "CWE-319",
    "Insecure Storage of Sensitive Information": "CWE-922",
    "Cryptographic Issues - Generic": "CWE-310",
    "Use of a Broken or Risky Cryptographic Algorithm": "CWE-327",
    "Use of Weak Hash": "CWE-328",
    "Use of Insufficiently Random Values": "CWE-330",
    "Inadequate Encryption Strength": "CWE-326",
    "Key Exchange without Entity Authentication": "CWE-322",
    "Improper Verification of Cryptographic Signature": "CWE-347",
    "Improper Certificate Validation": "CWE-295",
    "Man-in-the-Middle": "CWE-300",
    "Insufficiently Protected Credentials": "CWE-522",
    "Improper Input Validation": "CWE-20",
    "Violation of Secure Design Principles": "CWE-657",
    "Misconfiguration": "CWE-16",
    "Security Misconfiguration": "CWE-16",
    "Cross-Origin Resource Sharing (CORS)": "CWE-942",
    "Permissive Cross-domain Policy with Untrusted Domains": "CWE-942",
    "Phishing": "CWE-451",
    "User Interface (UI) Misrepresentation of Critical Information": "CWE-451",
    "Improper Neutralization of Input During Web Page Generation": "CWE-79",
    "Server-Side Template Injection": "CWE-1336",
    "Improper Handling of URL Encoding": "CWE-177",
    "Forced Browsing": "CWE-425",
    "Client-Side Enforcement of Server-Side Security": "CWE-602",
    "Use of Hard-coded Credentials": "CWE-798",
    "Use of Hard-coded Password": "CWE-259",
    "Use of Hard-coded Cryptographic Key": "CWE-321",
    "Unrestricted Upload of File with Dangerous Type": "CWE-434",
    "Remote File Inclusion": "CWE-98",
    "PHP Remote File Inclusion": "CWE-98",
    "Improper Link Resolution Before File Access ('Link Following')": "CWE-59",
    "Untrusted Search Path": "CWE-426",
    "Uncontrolled Search Path Element": "CWE-427",
    "Download of Code Without Integrity Check": "CWE-494",
    "Inclusion of Functionality from Untrusted Control Sphere": "CWE-829",
    "Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')": "CWE-470",
    "Reliance on Untrusted Inputs in a Security Decision": "CWE-807",
    "Reliance on Cookies without Validation and Integrity Checking": "CWE-565",
    "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute": "CWE-614",
    "Sensitive Cookie Without 'HttpOnly' Flag": "CWE-1004",
    "Use of Components with Known Vulnerabilities": "CWE-1035",
    "Using Components with Known Vulnerabilities": "CWE-1035",
    "Improper Handling of Exceptional Conditions": "CWE-755",
    "Improper Output Neutralization for Logs": "CWE-117",
    "Insufficient Logging": "CWE-778",
    "Insecure Temporary File": "CWE-377",
    "External Control of File Name or Path": "CWE-73",
    "Exposed Dangerous Method or Function": "CWE-749",
    "Subdomain Takeover": "CWE-284",
    "Cache Poisoning": "CWE-444",
    "CSV Injection": "CWE-1236",
    "Improper Neutralization of Formula Elements in a CSV File": "CWE-1236",
    "Improper Restriction of Operations within the Bounds of a Memory Buffer": "CWE-119",
    "Use of Inherently Dangerous Function": "CWE-242",
    "Reliance on Reverse DNS Resolution for a Security-Critical Action": "CWE-350",
    "Incorrect Comparison": "CWE-697",
    "Improper Export of Android Application Components": "CWE-926",
    "Leftover Debug Code": "CWE-489",
    "Debug Info": "CWE-215",
    "Plaintext Storage of a Password": "CWE-256",
    "Unprotected Transport of Credentials": "CWE-523",
    "Assumed-Immutable Data": "CWE-371",
    "LLM01: Prompt Injection": "CWE-77",
    "LLM05: Supply Chain Vulnerabilities": "CWE-1395",
    "Eval Injection": "CWE-95",
    "External Control of Critical State Data": "CWE-642",
    "Data Amplification": "CWE-400",
    "File Manipulation": "CWE-73",
    "Embedded Malicious Code": "CWE-506",
}

WEAKNESS_TO_CWE: dict[str, str] = {
    **_EXPANDED_WEAKNESS_TO_CWE,
    **dict(getattr(_core_taxonomy, "WEAKNESS_TO_CWE", {})),
}
_WEAKNESS_TO_CWE_LOWER: dict[str, str] = {k.lower(): v for k, v in WEAKNESS_TO_CWE.items()}


def guess_weakness(title: str, body: str | None = None) -> str:
    """Infer HackerOne weakness name from title (and optional body first-500-char fallback).

    Returns '' sentinel when unclassifiable.
    """
    if _CORE_GUESS_ACCEPTS_BODY:
        return _core_taxonomy.guess_weakness(title, body)  # type: ignore[call-arg]
    res = _core_taxonomy.guess_weakness(title)
    if res or not body:
        return res
    snippet = body.strip()[:500]
    if not snippet:
        return ""
    return _core_taxonomy.guess_weakness(snippet)


def cwe_for_weakness(weakness: str | None) -> str | None:
    if not weakness:
        return None
    core_fn = getattr(_core_taxonomy, "cwe_for_weakness", None)
    if callable(core_fn):
        c = core_fn(weakness)
        if c:
            return c
    w = weakness.strip()
    return WEAKNESS_TO_CWE.get(w) or _WEAKNESS_TO_CWE_LOWER.get(w.lower())


# Deterministic CWE -> Boresight 17-class map (complementing `core.taxonomy.class_for_cwe`)
_BUILTIN_CWE_TO_CLASS: dict[str, str] = {}
for _w_name, _cwe_code in WEAKNESS_TO_CWE.items():
    _cdef = _core_taxonomy.class_of(_w_name)
    if _cdef.id != "OTHER" and _cwe_code not in _BUILTIN_CWE_TO_CLASS:
        _BUILTIN_CWE_TO_CLASS[_cwe_code] = _cdef.id

_BUILTIN_CWE_TO_CLASS.update(
    {
        "CWE-20": "INJ",
        "CWE-22": "TRAV",
        "CWE-23": "TRAV",
        "CWE-24": "TRAV",
        "CWE-25": "TRAV",
        "CWE-26": "TRAV",
        "CWE-27": "TRAV",
        "CWE-28": "TRAV",
        "CWE-29": "TRAV",
        "CWE-30": "TRAV",
        "CWE-31": "TRAV",
        "CWE-32": "TRAV",
        "CWE-33": "TRAV",
        "CWE-34": "TRAV",
        "CWE-35": "TRAV",
        "CWE-36": "TRAV",
        "CWE-37": "TRAV",
        "CWE-38": "TRAV",
        "CWE-39": "TRAV",
        "CWE-40": "TRAV",
        "CWE-41": "TRAV",
        "CWE-59": "TRAV",
        "CWE-61": "TRAV",
        "CWE-73": "TRAV",
        "CWE-74": "INJ",
        "CWE-75": "INJ",
        "CWE-76": "INJ",
        "CWE-77": "RCE",
        "CWE-78": "RCE",
        "CWE-79": "XSS",
        "CWE-80": "XSS",
        "CWE-81": "XSS",
        "CWE-83": "XSS",
        "CWE-84": "XSS",
        "CWE-85": "XSS",
        "CWE-86": "XSS",
        "CWE-87": "XSS",
        "CWE-88": "INJ",
        "CWE-89": "SQLI",
        "CWE-90": "INJ",
        "CWE-91": "INJ",
        "CWE-93": "INJ",
        "CWE-94": "RCE",
        "CWE-95": "RCE",
        "CWE-96": "RCE",
        "CWE-97": "RCE",
        "CWE-98": "RCE",
        "CWE-99": "INJ",
        "CWE-113": "INJ",
        "CWE-116": "INJ",
        "CWE-117": "INJ",
        "CWE-119": "MEM",
        "CWE-120": "MEM",
        "CWE-121": "MEM",
        "CWE-122": "MEM",
        "CWE-123": "MEM",
        "CWE-124": "MEM",
        "CWE-125": "MEM",
        "CWE-126": "MEM",
        "CWE-127": "MEM",
        "CWE-128": "MEM",
        "CWE-129": "MEM",
        "CWE-131": "MEM",
        "CWE-134": "MEM",
        "CWE-170": "MEM",
        "CWE-189": "MEM",
        "CWE-190": "MEM",
        "CWE-191": "MEM",
        "CWE-193": "MEM",
        "CWE-194": "MEM",
        "CWE-195": "MEM",
        "CWE-196": "MEM",
        "CWE-197": "MEM",
        "CWE-415": "MEM",
        "CWE-416": "MEM",
        "CWE-476": "MEM",
        "CWE-562": "MEM",
        "CWE-680": "MEM",
        "CWE-787": "MEM",
        "CWE-788": "MEM",
        "CWE-805": "MEM",
        "CWE-822": "MEM",
        "CWE-823": "MEM",
        "CWE-824": "MEM",
        "CWE-825": "MEM",
        "CWE-843": "MEM",
        "CWE-908": "MEM",
        "CWE-200": "INFO",
        "CWE-201": "INFO",
        "CWE-203": "INFO",
        "CWE-204": "INFO",
        "CWE-208": "INFO",
        "CWE-209": "INFO",
        "CWE-212": "INFO",
        "CWE-213": "INFO",
        "CWE-214": "INFO",
        "CWE-215": "INFO",
        "CWE-359": "INFO",
        "CWE-497": "INFO",
        "CWE-525": "INFO",
        "CWE-532": "INFO",
        "CWE-538": "INFO",
        "CWE-540": "INFO",
        "CWE-548": "INFO",
        "CWE-598": "INFO",
        "CWE-250": "ACL",
        "CWE-256": "AUTH",
        "CWE-257": "AUTH",
        "CWE-259": "AUTH",
        "CWE-260": "AUTH",
        "CWE-266": "ACL",
        "CWE-267": "ACL",
        "CWE-268": "ACL",
        "CWE-269": "ACL",
        "CWE-270": "ACL",
        "CWE-271": "ACL",
        "CWE-272": "ACL",
        "CWE-273": "ACL",
        "CWE-274": "ACL",
        "CWE-276": "ACL",
        "CWE-277": "ACL",
        "CWE-278": "ACL",
        "CWE-279": "ACL",
        "CWE-280": "ACL",
        "CWE-281": "ACL",
        "CWE-282": "ACL",
        "CWE-283": "ACL",
        "CWE-284": "ACL",
        "CWE-285": "ACL",
        "CWE-286": "ACL",
        "CWE-287": "AUTH",
        "CWE-288": "AUTH",
        "CWE-289": "AUTH",
        "CWE-290": "AUTH",
        "CWE-294": "AUTH",
        "CWE-302": "AUTH",
        "CWE-303": "AUTH",
        "CWE-304": "AUTH",
        "CWE-305": "AUTH",
        "CWE-306": "AUTH",
        "CWE-307": "AUTH",
        "CWE-308": "AUTH",
        "CWE-384": "AUTH",
        "CWE-425": "ACL",
        "CWE-521": "AUTH",
        "CWE-522": "AUTH",
        "CWE-523": "AUTH",
        "CWE-565": "AUTH",
        "CWE-602": "ACL",
        "CWE-613": "AUTH",
        "CWE-614": "CONF",
        "CWE-620": "AUTH",
        "CWE-639": "IDOR",
        "CWE-640": "AUTH",
        "CWE-732": "ACL",
        "CWE-798": "AUTH",
        "CWE-862": "ACL",
        "CWE-863": "ACL",
        "CWE-926": "ACL",
        "CWE-1004": "CONF",
        "CWE-295": "CRYPTO",
        "CWE-296": "CRYPTO",
        "CWE-297": "CRYPTO",
        "CWE-298": "CRYPTO",
        "CWE-299": "CRYPTO",
        "CWE-300": "CRYPTO",
        "CWE-310": "CRYPTO",
        "CWE-311": "CRYPTO",
        "CWE-312": "INFO",
        "CWE-319": "CRYPTO",
        "CWE-321": "CRYPTO",
        "CWE-322": "CRYPTO",
        "CWE-323": "CRYPTO",
        "CWE-324": "CRYPTO",
        "CWE-325": "CRYPTO",
        "CWE-326": "CRYPTO",
        "CWE-327": "CRYPTO",
        "CWE-328": "CRYPTO",
        "CWE-329": "CRYPTO",
        "CWE-330": "CRYPTO",
        "CWE-331": "CRYPTO",
        "CWE-332": "CRYPTO",
        "CWE-335": "CRYPTO",
        "CWE-336": "CRYPTO",
        "CWE-337": "CRYPTO",
        "CWE-338": "CRYPTO",
        "CWE-345": "CRYPTO",
        "CWE-346": "CONF",
        "CWE-347": "CRYPTO",
        "CWE-348": "AUTH",
        "CWE-349": "CONF",
        "CWE-350": "CRYPTO",
        "CWE-757": "CRYPTO",
        "CWE-759": "CRYPTO",
        "CWE-760": "CRYPTO",
        "CWE-916": "CRYPTO",
        "CWE-352": "CSRF",
        "CWE-362": "LOGIC",
        "CWE-363": "LOGIC",
        "CWE-364": "LOGIC",
        "CWE-366": "LOGIC",
        "CWE-367": "LOGIC",
        "CWE-368": "LOGIC",
        "CWE-371": "LOGIC",
        "CWE-377": "CONF",
        "CWE-400": "DOS",
        "CWE-401": "DOS",
        "CWE-404": "DOS",
        "CWE-405": "DOS",
        "CWE-406": "DOS",
        "CWE-407": "DOS",
        "CWE-409": "DOS",
        "CWE-426": "TRAV",
        "CWE-427": "TRAV",
        "CWE-434": "RCE",
        "CWE-444": "INJ",
        "CWE-451": "CONF",
        "CWE-470": "RCE",
        "CWE-489": "INFO",
        "CWE-494": "RCE",
        "CWE-502": "RCE",
        "CWE-506": "RCE",
        "CWE-601": "REDIR",
        "CWE-611": "INJ",
        "CWE-642": "LOGIC",
        "CWE-643": "INJ",
        "CWE-657": "CONF",
        "CWE-674": "DOS",
        "CWE-693": "CONF",
        "CWE-697": "LOGIC",
        "CWE-706": "TRAV",
        "CWE-749": "RCE",
        "CWE-755": "CONF",
        "CWE-770": "DOS",
        "CWE-776": "DOS",
        "CWE-778": "CONF",
        "CWE-807": "ACL",
        "CWE-829": "RCE",
        "CWE-834": "DOS",
        "CWE-835": "DOS",
        "CWE-840": "LOGIC",
        "CWE-841": "LOGIC",
        "CWE-915": "IDOR",
        "CWE-917": "RCE",
        "CWE-918": "SSRF",
        "CWE-922": "INFO",
        "CWE-942": "CONF",
        "CWE-943": "SQLI",
        "CWE-1007": "CONF",
        "CWE-1021": "CONF",
        "CWE-1022": "XSS",
        "CWE-1035": "CONF",
        "CWE-1104": "CONF",
        "CWE-1236": "INJ",
        "CWE-1321": "INJ",
        "CWE-1333": "DOS",
        "CWE-1336": "RCE",
        "CWE-1395": "CONF",
    }
)

_CWE_EXTRACT_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)

_TECHNIQUE_CLASS_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bxss\b|cross[- ]site scripting|dom[- ]based|dom clobber|css injection|tabnabbing|window\.opener|html injection|script injection|content security policy|\bcsp\b", re.I), "XSS"),
    (re.compile(r"\bcsrf\b|cross[- ]site request forgery|\bxsrf\b", re.I), "CSRF"),
    (re.compile(r"\bssrf\b|server[- ]side request forgery|dns rebinding|metadata service|169\.254|\bimds\b", re.I), "SSRF"),
    (re.compile(r"\bsqli\b|sql injection|nosql injection|orm (?:leak|injection)|hibernate|hql|jpql|cypher injection|sqlite|postgres|mysql|mssql|oracle sql", re.I), "SQLI"),
    (re.compile(r"\bidor\b|\bbola\b|\bbfla\b|insecure direct object|mass assignment|object[- ]level authorization", re.I), "IDOR"),
    (
        re.compile(
            r"\brce\b|remote code|command execution|command injection|deserialization|unserializ|pickle|yaml\.load|"
            r"\bssti\b|template injection|ognl|spel|el injection|string interpolation|log4shell|jndi|file upload|"
            r"webshell|reverse[- ]shell|bind[- ]shell|code execution|arbitrary code|arbitrary java|arbitrary command|"
            r"\beval\b|\bexec\b|scripting|powershell|shellcode|java rmi|server side include|\bssi\b|latex|xslt|"
            r"scheduled task|cron|\bwmi\b|remote root|embedded payload|malware|backdoor|trojan|supply chain|plugin execution|"
            r"unsafe reflection|dynamic loading|process injection|dll injection|rootkit|bootkit|implant|\bc2\b|command and control",
            re.I,
        ),
        "RCE",
    ),
    (
        re.compile(
            r"path traversal|directory traversal|\blfi\b|\brfi\b|file inclusion|zip slip|symlink|link following|"
            r"arbitrary file|file read|file write|file download|file manipulation|search path|unquoted service|"
            r"pathname|file system|directory indexing",
            re.I,
        ),
        "TRAV",
    ),
    (
        re.compile(
            r"authentication|credential|password|oauth|oidc|saml|\bjwt\b|json web token|session|\bmfa\b|\b2fa\b|totp|"
            r"brute[- ]force|kerberos|ntlm|pass[- ]the[- ]hash|login|logon|\bsso\b|account takeover|cookie|"
            r"token|api key|secret|bearer|biometric|identity|kerberoast|as-rep|golden ticket|silver ticket|"
            r"credential dumping|lsass|mimikatz|shadow file|keychain|vault",
            re.I,
        ),
        "AUTH",
    ),
    (
        re.compile(
            r"privilege escalation|authorization|access control|unauthorized|unauthorised|sudo|suid|sgid|capabilities|"
            r"\buac\b|\brbac\b|\babac\b|\bacl\b|impersonat|lateral movement|defense evasion|defense impairment|"
            r"persistence|\biam\b|role|permission|ownership|sandbox escape|container escape|breakout|middleware bypass|"
            r"trust boundary|isolation|multi[- ]tenant|tenant|admin|\broot\b|hijack|bypass|escalation|policy|"
            r"push protection|branch protection|exempt repository",
            re.I,
        ),
        "ACL",
    ),
    (
        re.compile(
            r"information disclosure|information exposure|data exposure|sensitive|\bpii\b|privacy|directory listing|"
            r"source code|enumeration|reconnaissance|discovery|exfiltration|collection|eavesdropping|sniffing|"
            r"interception|wiretap|fingerprinting|banner|metadata|debug|stack trace|error message|log file|"
            r"backup file|env file|\.git\b|leak|disclos|expose|excavation|footprinting|osint|\brecon\b|\bscan\b",
            re.I,
        ),
        "INFO",
    ),
    (re.compile(r"open redirect|url redirect|redirection", re.I), "REDIR"),
    (re.compile(r"phishing|homograph|homoglyph|spoof|typosquat|pharming|ui redress|clickjacking|frame|overlay", re.I), "CONF"),
    (
        re.compile(
            r"business logic|race condition|toctou|concurrency|deadlock|\block\b|synchronization|thread|mutex|"
            r"atomic|state machine|workflow|payment|coupon|billing|quota|comparison|incomplete comparison|"
            r"duplicate validation|order of operations|state data|time[- ]of[- ]check|replay|idempotenc|consent|logic",
            re.I,
        ),
        "LOGIC",
    ),
    (
        re.compile(
            r"buffer|heap|stack|overflow|underflow|use[- ]after[- ]free|out[- ]of[- ]bounds|memory|pointer|"
            r"null deref|double free|format string|integer|numeric|truncation|sign extension|type confusion|"
            r"off[- ]by[- ]one|uninitialized|allocation|\bfree\b|malloc|memcpy|linear memory|webassembly|wasm|"
            r"return value|unchecked|\bcast\b|bounds|corrupt|segfault|crash|unhandled exception",
            re.I,
        ),
        "MEM",
    ),
    (
        re.compile(
            r"denial of service|\bdos\b|\bddos\b|redos|regular expression|resource consumption|resource exhaustion|"
            r"flood|amplification|recursion|infinite loop|starvation|throttl|rate limit|zip bomb|"
            r"billion laughs|entity expansion|\bcpu\b|memory leak|disk space|availability|shutdown|wipe|ransomware|impact",
            re.I,
        ),
        "DOS",
    ),
    (
        re.compile(
            r"\bxxe\b|xml external|request smuggling|\bcrlf\b|header injection|response splitting|ldap injection|"
            r"xpath injection|xquery|graphql|parameter pollution|prototype pollution|http/2|websocket|prompt injection|"
            r"csv injection|formula injection|email injection|smtp|argument injection|input validation|"
            r"neutralization|sanitiz|encod|decod|parser|desync|injection|escape|delimiter|unicode|charset|mime|content[- ]type",
            re.I,
        ),
        "INJ",
    ),
    (
        re.compile(
            r"cryptograph|\btls\b|\bssl\b|cipher|certificate|x\.?509|hash|hmac|random|prng|\brng\b|entropy|"
            r"encryption|decryption|padding oracle|signature|key exchange|key management|\baes\b|\brsa\b|ecdsa|ed25519|"
            r"diffie|pkcs|jwt sign|type juggling|timing attack|side[- ]channel|weak algorithm|md5|sha1",
            re.I,
        ),
        "CRYPTO",
    ),
    (
        re.compile(
            r"misconfiguration|\bcors\b|cache poisoning|subdomain takeover|hardening|headers|docker|kubernetes|"
            r"\bk8s\b|\baws\b|azure|\bgcp\b|\bs3\b|cloud|\bdns\b|\bsmb\b|\bssh\b|\bftp\b|snmp|logging|siem|proxy|"
            r"reverse proxy|virtual host|management interface|dependency|component|package|ci/cd|pipeline|"
            r"browser extension|mobile|android|\bios\b|api security|\bllm\b|\bai\b|machine learning|architecture|"
            r"design|configuration|default|interface|network|protocol|service|server|web|application|client|"
            r"environment variable|testing|methodology|security|audit|compliance|monitoring|detection|alert|"
            r"rule|hacktool|agent|multiple vulnerabilities",
            re.I,
        ),
        "CONF",
    ),
]

_ATTACK_TACTIC_CLASS: dict[str, str] = {
    "execution": "RCE",
    "command and control": "RCE",
    "stealth": "ACL",
    "persistence": "ACL",
    "privilege escalation": "ACL",
    "defense evasion": "ACL",
    "defense impairment": "ACL",
    "lateral movement": "ACL",
    "credential access": "AUTH",
    "discovery": "INFO",
    "collection": "INFO",
    "exfiltration": "INFO",
    "reconnaissance": "INFO",
    "impact": "DOS",
    "inhibit response function": "DOS",
    "impair process control": "DOS",
    "initial access": "CONF",
    "resource development": "CONF",
}


def class_for_cwe(cwe_id: str | None) -> str | None:
    """Resolve a CWE identifier (`CWE-NNN` or `NNN`) to a canonical Boresight class ID."""
    if not cwe_id:
        return None
    core_fn = getattr(_core_taxonomy, "class_for_cwe", None)
    if callable(core_fn):
        res = core_fn(cwe_id)
        if res and res != "OTHER":
            return str(res)
    s = str(cwe_id).strip().upper()
    if s.isdigit():
        s = f"CWE-{s}"
    m = _CWE_EXTRACT_RE.search(s)
    if not m:
        return None
    return _BUILTIN_CWE_TO_CLASS.get(f"CWE-{m.group(1)}")


def classify_technique(
    topic: str | None,
    path: str | None = None,
    text: str | None = None,
    *,
    source: str | None = None,
) -> str | None:
    """Classify a `techniques` row using `(topic + path + first 400 chars)` + `class_for_cwe()`."""
    t_str = (topic or "").strip()
    p_str = (path or "").strip()
    head = (text or "").strip()[:400]
    src = (source or "").strip()

    # 1. Explicit CWE ID lookup in path or first 400 chars of body
    for blob in (p_str, head):
        if not blob:
            continue
        for cwe_num in _CWE_EXTRACT_RE.findall(blob):
            cid = class_for_cwe(f"CWE-{cwe_num}")
            if cid:
                return cid

    # 2. Canonical core taxonomy CLASSES patterns on (topic + path), then + first 400 chars
    hdr_hay = f"{t_str} {p_str}".strip()
    full_hay = f"{t_str} {p_str} {head}".strip()
    for hay in (hdr_hay, full_hay):
        if not hay:
            continue
        for cid, _name, pat in CLASSES:
            if pat.search(hay):
                return cid

    # 3. Expanded infosec keyword rules on (topic + path) first, then (topic + path + first 400 chars)
    for hay in (hdr_hay, full_hay):
        if not hay:
            continue
        for pat, cid in _TECHNIQUE_CLASS_HINTS:
            if pat.search(hay):
                return cid

    # 4. MITRE ATT&CK tactic fallback
    if src == "MITRE-ATTACK" or t_str.lower().startswith("att&ck"):
        tactic_part = t_str.split("/", 1)[-1].strip().lower()
        if tactic_part in _ATTACK_TACTIC_CLASS:
            return _ATTACK_TACTIC_CLASS[tactic_part]

    return None


def reindex_null_techniques(conn: sqlite3.Connection, *, batch_size: int = 500) -> int:
    """Backfill `techniques.class_id` for NULL rows using `(topic + path + first 400 chars)`."""
    null_rows = conn.execute(
        "SELECT id, source, topic, path, substr(text, 1, 450) AS head FROM techniques WHERE class_id IS NULL ORDER BY id"
    ).fetchall()
    if not null_rows:
        return 0
    updates: list[tuple[str, int]] = []
    for r in null_rows:
        cid = classify_technique(r["topic"], r["path"], r["head"], source=r["source"])
        if cid:
            updates.append((cid, int(r["id"])))
    if not updates:
        return 0
    for start in range(0, len(updates), batch_size):
        chunk = updates[start : start + batch_size]
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.executemany("UPDATE techniques SET class_id = ? WHERE id = ?", chunk)
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    return len(updates)


# ---------------------------------------------------------------------------
# 2. CVSS:3.1 Vector Synthesis from H1 severity.metrics
# ---------------------------------------------------------------------------
_AV = {"network": "N", "adjacent": "A", "adjacent_network": "A", "local": "L", "physical": "P"}
_AC = {"low": "L", "high": "H"}
_PR = {"none": "N", "low": "L", "high": "H"}
_UI = {"none": "N", "required": "R"}
_S = {"unchanged": "U", "changed": "C"}
_CIA = {"none": "N", "low": "L", "high": "H"}


def synthesize_cvss_vector(severity_obj: dict[str, Any] | None) -> str | None:
    """Build CVSS:3.1 vector string from HackerOne's severity.metrics dict."""
    if not isinstance(severity_obj, dict):
        return None
    metrics = severity_obj.get("metrics")
    if not isinstance(metrics, dict):
        return None
    norm = lambda k: str(metrics.get(k) or "").strip().lower()
    av = _AV.get(norm("attack_vector"))
    ac = _AC.get(norm("attack_complexity"))
    pr = _PR.get(norm("privileges_required"))
    ui = _UI.get(norm("user_interaction"))
    sc = _S.get(norm("scope"))
    co = _CIA.get(norm("confidentiality"))
    ig = _CIA.get(norm("integrity"))
    avb = _CIA.get(norm("availability"))
    if all((av, ac, pr, ui, sc, co, ig, avb)):
        return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{sc}/C:{co}/I:{ig}/A:{avb}"
    return None


# ---------------------------------------------------------------------------
# 3. 18 Protection / Defense Bypass Tags & Cross-Report References
#    (Canonical parity with boresight.core.defences)
# ---------------------------------------------------------------------------
BYPASS_RE = _core_defences.BYPASS
REFIX_RE = _core_defences.REFIX
DEFENCES: list[tuple[str, str, re.Pattern[str] | None]] = [
    (d.id, d.name, None if d.id == "other" else d.re) for d in _core_defences.DEFENCES
]


def tag_report(title: str, text: str) -> list[str]:
    """Identify which of the 18 protection categories a report bypassed."""
    return sorted(_core_defences.tag_report(title, text))


def referenced_reports(title: str, text: str) -> list[int]:
    """Extract earlier report IDs referenced in bypass context (`#id` or `reports/<id>`)."""
    return sorted(_core_defences.referenced_reports(title, text))


# ---------------------------------------------------------------------------
# 4. Markdown Code-Fence-Aware Passage Chunker (BOTH body AND summary!)
#    Deduplicates identical boilerplate sections & merges <100-char fragments.
# ---------------------------------------------------------------------------
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_HEADING_MD_RE = re.compile(r"^\s{0,3}(#{1,4})\s+([^\n#]{2,90}?)\s*#*\s*$")
_HEADING_BOLD_RE = re.compile(r"^\s{0,3}\*\*([^\n*]{2,90}?)\*\*:?\s*$")
_BOILERPLATE_NORM_RE = re.compile(r"\s+")
_BOILERPLATE_ONLY_RE = re.compile(
    r"^(?:hi(?:\s+team|\s+there|\s+security\s+team)?|hello(?:\s+team)?|thanks(?:!|\.)?|thank\s+you(?:!|\.)?|"
    r"best\s+regards|regards|cheers|steps\s+to\s+reproduce|proof\s+of\s+concept|poc|impact|summary|"
    r"description|remediation|references|supporting\s+material/references)[:.,!\-\s]*$",
    re.I,
)


def _norm_passage_key(text: str) -> str:
    return _BOILERPLATE_NORM_RE.sub(" ", text.strip().lower())


def split_passages(
    text: str,
    *,
    max_chars: int = 1400,
    min_chars: int = 100,
    min_heading_chars: int = 60,
    max_passages: int = 40,
    default_heading: str = "",
) -> list[tuple[str | None, str]]:
    """Split Markdown write-up or summary into passages without splitting inside code fences.

    Merges short (<100-char) fragments into adjacent passages under the same heading,
    skips pure boilerplate stubs, and deduplicates identical passages within the document.
    """
    if not text or not text.strip():
        return []

    # Step 1: Parse into logical blocks (heading or paragraph/code-block), respecting fences.
    blocks: list[tuple[str, str]] = []  # ("heading" | "para", content)
    cur_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0

    def flush_para() -> None:
        if not cur_lines:
            return
        joined = "\n".join(cur_lines).strip()
        cur_lines.clear()
        if joined:
            blocks.append(("para", joined))

    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        fm = _FENCE_RE.match(raw_line)
        if fm:
            marker = fm.group(1)
            ch, ln = marker[0], len(marker)
            if fence_char is None:
                fence_char, fence_len = ch, ln
                cur_lines.append(raw_line)
                continue
            if ch == fence_char and ln >= fence_len and raw_line.strip() == marker:
                cur_lines.append(raw_line)
                fence_char, fence_len = None, 0
                continue
            cur_lines.append(raw_line)
            continue

        if fence_char is not None:
            cur_lines.append(raw_line)
            continue

        if not raw_line.strip():
            flush_para()
            continue

        hm = _HEADING_MD_RE.match(raw_line) or _HEADING_BOLD_RE.match(raw_line)
        if hm:
            flush_para()
            heading_txt = hm.group(2 if hm.lastindex == 2 else 1).strip().rstrip(":")
            if heading_txt:
                blocks.append(("heading", heading_txt))
            continue

        cur_lines.append(raw_line)

    flush_para()

    # Step 2: Pack blocks into <= max_chars passages under their active heading,
    # deduplicating identical boilerplate paragraphs/chunks and merging short fragments.
    out: list[tuple[str | None, str]] = []
    seen_keys: set[str] = set()
    seen_para_keys: set[str] = set()
    heading = default_heading
    buf = ""

    def emit(h: str, content: str) -> None:
        cleaned = content.strip()
        if not cleaned or _BOILERPLATE_ONLY_RE.match(cleaned):
            return
        eff_heading = h or None
        norm_k = _norm_passage_key(cleaned)
        if norm_k in seen_keys:
            return

        # Merge short (<min_chars) fragments into the previous passage under the same heading
        # (or into a previous passage if headingless) when combined size stays reasonable.
        if len(cleaned) < min_chars:
            if out and out[-1][0] == eff_heading and len(out[-1][1]) + 2 + len(cleaned) <= max_chars + 250:
                merged = f"{out[-1][1]}\n\n{cleaned}"
                out[-1] = (out[-1][0], merged)
                seen_keys.add(norm_k)
                seen_keys.add(_norm_passage_key(merged))
                return
            # Allow a standalone heading-bound section (e.g., `## Impact` or `Summary`) if >= min_heading_chars
            if eff_heading is not None and len(cleaned) >= min_heading_chars:
                if len(out) < max_passages:
                    out.append((eff_heading, cleaned))
                    seen_keys.add(norm_k)
                return
            return

        if len(out) < max_passages:
            out.append((eff_heading, cleaned))
            seen_keys.add(norm_k)

    def flush_buf() -> None:
        nonlocal buf
        if buf:
            emit(heading, buf)
            buf = ""

    for kind, content in blocks:
        if len(out) >= max_passages:
            break
        if kind == "heading":
            flush_buf()
            heading = content
            continue

        # Deduplicate repeated boilerplate paragraphs (>= 80 chars) across the document
        if len(content) >= 80:
            pk = _norm_passage_key(content)
            if pk in seen_para_keys:
                continue
            seen_para_keys.add(pk)

        if len(content) > max_chars:
            flush_buf()
            pos = 0
            n = len(content)
            while pos < n and len(out) < max_passages:
                end = min(n, pos + max_chars)
                if end < n:
                    nl = content.rfind("\n", pos + min_heading_chars, end)
                    if nl > pos:
                        end = nl
                emit(heading, content[pos:end])
                pos = end + (1 if end < n and content[end : end + 1] == "\n" else 0)
            continue

        if buf and len(buf) + 2 + len(content) > max_chars and len(buf) > 200:
            flush_buf()
        buf = f"{buf}\n\n{content}" if buf else content

    flush_buf()

    # Fallback: if the entire document was a single meaningful 60-99 char headingless block, keep it.
    if not out:
        whole = text.strip()
        if len(whole) >= min_heading_chars and not _BOILERPLATE_ONLY_RE.match(whole):
            out.append((default_heading or None, whole[:max_chars]))

    return out[:max_passages]


def build_report_sections(
    body: str | None,
    summary: str | None,
    *,
    max_total: int = 40,
) -> list[tuple[str, str | None, str]]:
    """Return list of (origin, heading, text) chunking BOTH body and summary with cross-origin dedup."""
    results: list[tuple[str, str | None, str]] = []
    seen_keys: set[str] = set()
    has_body = bool(body and body.strip())
    has_summary = bool(summary and summary.strip())

    # Reserve up to 10 passages for summary when body is also present, or all 40 for summary-only reports.
    if has_body:
        body_cap = max_total - (min(10, max_total // 4) if has_summary else 0)
        for h, t in split_passages(body or "", max_passages=body_cap):
            nk = _norm_passage_key(t)
            if nk not in seen_keys:
                seen_keys.add(nk)
                results.append(("body", h, t))

    if has_summary and len(results) < max_total:
        rem = max_total - len(results)
        for h, t in split_passages(summary or "", max_passages=rem, default_heading="Summary"):
            nk = _norm_passage_key(t)
            if nk not in seen_keys and not (len(nk) >= 80 and any(nk in prev for prev in seen_keys)):
                seen_keys.add(nk)
                results.append(("summary", h, t))

    return results[:max_total]


# ---------------------------------------------------------------------------
# 5. Entity Graph Materialization (`entity_links`)
# ---------------------------------------------------------------------------
_CWE_TOKEN_RE = re.compile(r"\bCWE-(\d+)\b", re.I)
_CAPEC_TOKEN_RE = re.compile(r"\bCAPEC-(\d+)\b", re.I)
_ATTACK_TOKEN_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
_SIGMA_ATTACK_RE = re.compile(r"\battack\.(t\d{4}(?:\.\d{3})?)\b", re.I)
_CVE_TOKEN_RE = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.I)
_EDB_TOKEN_RE = re.compile(r"\bEDB-(\d+)\b", re.I)


def materialize_entity_links(conn: sqlite3.Connection) -> dict[str, int]:
    """Materialize normalized security graph edges into `entity_links`.

    Covers:
      - `report -> cwe` (`has_cwe`) and `report -> cve` (`mentions_cve`)
      - `cve -> cwe` (`has_cwe`)
      - `cwe <-> capec` (`related_capec` / `related_cwe`)
      - `capec -> attack` (`maps_to_attack`)
      - `sigma -> attack` (`detects_attack`)
      - `exploitdb -> cve` (`exploits_cve`)
    """
    ensure_ingest_schema(conn)
    counts: dict[str, int] = {}

    # 1. Reports -> CWE & Reports -> CVE
    rep_links: list[tuple[str, str, str, str, str, float]] = []
    for r in conn.execute(
        "SELECT id, cwe_id, cve_ids FROM reports WHERE cwe_id IS NOT NULL OR (cve_ids IS NOT NULL AND cve_ids != '[]')"
    ).fetchall():
        rid = str(r["id"])
        if r["cwe_id"]:
            for m in _CWE_TOKEN_RE.findall(str(r["cwe_id"])):
                rep_links.append(("report", rid, "has_cwe", "cwe", f"CWE-{m}", 1.0))
        raw_cves = r["cve_ids"]
        if raw_cves:
            try:
                parsed = json.loads(raw_cves) if isinstance(raw_cves, str) else []
            except Exception:
                parsed = _CVE_TOKEN_RE.findall(str(raw_cves))
            if isinstance(parsed, list):
                for c in parsed:
                    cm = _CVE_TOKEN_RE.search(str(c))
                    if cm:
                        rep_links.append(("report", rid, "mentions_cve", "cve", cm.group(1).upper(), 1.0))
    counts["reports"] = sync_entity_links_for_source(conn, "reports", rep_links)

    # 2. CVEs -> CWE
    cve_links: list[tuple[str, str, str, str, str, float]] = []
    for r in conn.execute("SELECT id, cwe FROM cves WHERE cwe IS NOT NULL AND cwe != ''").fetchall():
        cid = str(r["id"]).upper()
        for m in _CWE_TOKEN_RE.findall(str(r["cwe"])):
            cve_links.append(("cve", cid, "has_cwe", "cwe", f"CWE-{m}", 1.0))
    counts["cves"] = sync_entity_links_for_source(conn, "cves", cve_links)

    # 3. Techniques -> CWE<->CAPEC, CAPEC->ATT&CK, Sigma->ATT&CK, ExploitDB->CVE
    cwe_links: list[tuple[str, str, str, str, str, float]] = []
    capec_links: list[tuple[str, str, str, str, str, float]] = []
    sigma_links: list[tuple[str, str, str, str, str, float]] = []
    edb_links: list[tuple[str, str, str, str, str, float]] = []

    for r in conn.execute(
        """
        SELECT id, source, path, text
        FROM techniques
        WHERE source IN ('MITRE-CWE', 'MITRE-CAPEC', 'SigmaHQ', 'Exploit-DB')
        """
    ).fetchall():
        src = str(r["source"])
        path = str(r["path"] or "")
        text = str(r["text"] or "")
        tid = str(r["id"])

        if src == "MITRE-CWE":
            cm = _CWE_TOKEN_RE.search(path)
            if cm:
                cwe_id = f"CWE-{cm.group(1)}"
                for cap in set(_CAPEC_TOKEN_RE.findall(text)):
                    cap_id = f"CAPEC-{cap}"
                    cwe_links.append(("cwe", cwe_id, "related_capec", "capec", cap_id, 1.0))
                    cwe_links.append(("capec", cap_id, "related_cwe", "cwe", cwe_id, 1.0))
        elif src == "MITRE-CAPEC":
            am = _CAPEC_TOKEN_RE.search(path)
            if am:
                cap_id = f"CAPEC-{am.group(1)}"
                for cw in set(_CWE_TOKEN_RE.findall(text)):
                    cwe_id = f"CWE-{cw}"
                    capec_links.append(("capec", cap_id, "related_cwe", "cwe", cwe_id, 1.0))
                    capec_links.append(("cwe", cwe_id, "related_capec", "capec", cap_id, 1.0))
                for att in set(_ATTACK_TOKEN_RE.findall(text)):
                    capec_links.append(("capec", cap_id, "maps_to_attack", "attack", att.upper(), 1.0))
        elif src == "SigmaHQ":
            for att in set(_SIGMA_ATTACK_RE.findall(text)):
                sigma_links.append(("sigma", tid, "detects_attack", "attack", att.upper(), 1.0))
        elif src == "Exploit-DB":
            em = _EDB_TOKEN_RE.search(path)
            edb_key = f"EDB-{em.group(1)}" if em else tid
            for cv in set(_CVE_TOKEN_RE.findall(text)):
                edb_links.append(("exploitdb", edb_key, "exploits_cve", "cve", cv.upper(), 1.0))

    counts["MITRE-CWE"] = sync_entity_links_for_source(conn, "MITRE-CWE", cwe_links)
    counts["MITRE-CAPEC"] = sync_entity_links_for_source(conn, "MITRE-CAPEC", capec_links)
    counts["SigmaHQ"] = sync_entity_links_for_source(conn, "SigmaHQ", sigma_links)
    counts["Exploit-DB"] = sync_entity_links_for_source(conn, "Exploit-DB", edb_links)
    counts["total"] = sum(counts.values())
    return counts


# ---------------------------------------------------------------------------
# 6. DB Indexing Functions (Incremental Diff-Upsert + Full Pass)
# ---------------------------------------------------------------------------
def _sync_report_sections_in_tx(
    conn: sqlite3.Connection,
    report_id: int,
    desired: list[tuple[str, str | None, str]],
) -> tuple[int, int, int]:
    """Diff and incrementally upsert `sections` for one report, preserving stable section IDs.

    NEVER runs blanket `DELETE FROM sections WHERE report_id = ?`, preventing `ON DELETE CASCADE`
    from wiping `section_embeddings` on unchanged sections.
    Returns `(total_sections, changed_sections, deleted_sections)`.
    """
    existing = conn.execute(
        "SELECT id, seq, origin, heading, text FROM sections WHERE report_id = ? ORDER BY seq",
        (report_id,),
    ).fetchall()

    desired_tuples = [(seq, origin, heading, txt) for seq, (origin, heading, txt) in enumerate(desired)]
    existing_tuples = [
        (int(r["seq"]), str(r["origin"]), r["heading"], str(r["text"])) for r in existing
    ]

    if existing_tuples == desired_tuples:
        return len(desired_tuples), 0, 0

    existing_by_seq = {int(r["seq"]): r for r in existing}
    changed = 0

    for seq, origin, heading, txt in desired_tuples:
        ex = existing_by_seq.get(seq)
        if ex is None:
            conn.execute(
                """
                INSERT INTO sections (report_id, seq, origin, heading, text)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(report_id, seq) DO UPDATE SET
                    origin  = excluded.origin,
                    heading = excluded.heading,
                    text    = excluded.text
                """,
                (report_id, seq, origin, heading, txt),
            )
            changed += 1
        elif (str(ex["origin"]), ex["heading"], str(ex["text"])) != (origin, heading, txt):
            conn.execute(
                "UPDATE sections SET origin = ?, heading = ?, text = ? WHERE id = ?",
                (origin, heading, txt, int(ex["id"])),
            )
            changed += 1

    deleted = 0
    if len(existing) > len(desired_tuples):
        cur = conn.execute(
            "DELETE FROM sections WHERE report_id = ? AND seq >= ?",
            (report_id, len(desired_tuples)),
        )
        deleted = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

    return len(desired_tuples), changed, deleted


def index_reports_in_tx(
    conn: sqlite3.Connection,
    rows: list[sqlite3.Row],
    known_ids: set[int],
) -> tuple[int, int, int, int]:
    """Index a batch of reports inside an active SQLite transaction.

    Updates `weakness_guess` (using title + body-first-500-char fallback when NULL or ''),
    `cwe_id` (using expanded WEAKNESS_TO_CWE), incremental `sections` (preserving stable IDs),
    `report_tags`, and `report_refs`.
    Returns (n_guessed, n_sections, n_tags, n_refs).
    """
    n_guessed = 0
    n_sections = 0
    n_tags = 0
    n_refs = 0

    del_tag = "DELETE FROM report_tags WHERE report_id = ?"
    ins_tag = "INSERT OR IGNORE INTO report_tags (report_id, tag) VALUES (?, ?)"
    del_ref = "DELETE FROM report_refs WHERE report_id = ?"
    ins_ref = "INSERT OR IGNORE INTO report_refs (report_id, ref_id) VALUES (?, ?)"

    for r in rows:
        rid = int(r["id"])
        title = r["title"] or ""
        weakness = r["weakness"]
        weakness_guess = r["weakness_guess"]
        cwe_id = r["cwe_id"]
        summary = r["summary"]
        body = r["body"]
        body_hint = (body or summary or "")[:500]

        eff_weak = weakness
        if not weakness and (weakness_guess is None or (weakness_guess == "" and body_hint)):
            guessed = guess_weakness(title, body=body_hint or None)
            if guessed != weakness_guess:
                conn.execute("UPDATE reports SET weakness_guess = ? WHERE id = ?", (guessed, rid))
            eff_weak = guessed or None
            if guessed:
                n_guessed += 1
        elif not weakness and weakness_guess:
            eff_weak = weakness_guess

        if not cwe_id and eff_weak:
            mapped_cwe = cwe_for_weakness(eff_weak)
            if mapped_cwe:
                conn.execute("UPDATE reports SET cwe_id = ? WHERE id = ?", (mapped_cwe, rid))

        # Incremental diff-upsert of sections (preserves section IDs & section_embeddings!)
        secs = build_report_sections(body, summary)
        sec_cnt, _sec_changed, _sec_del = _sync_report_sections_in_tx(conn, rid, secs)
        n_sections += sec_cnt

        # Diff-update bypass tags & refs
        combined = "\n\n".join(p for p in (summary, body) if p)
        tags = tag_report(title, combined)
        refs = [ref_id for ref_id in referenced_reports(title, combined) if ref_id != rid and ref_id in known_ids]
        if refs and "fix" not in tags:
            tags.append("fix")
        tags = sorted(set(tags))

        existing_tags = sorted(
            str(x[0]) for x in conn.execute("SELECT tag FROM report_tags WHERE report_id = ?", (rid,)).fetchall()
        )
        if existing_tags != tags:
            conn.execute(del_tag, (rid,))
            if tags:
                conn.executemany(ins_tag, [(rid, t) for t in tags])
        if tags:
            n_tags += len(tags)

        target_refs = refs if tags else []
        existing_refs = sorted(
            int(x[0]) for x in conn.execute("SELECT ref_id FROM report_refs WHERE report_id = ?", (rid,)).fetchall()
        )
        if existing_refs != target_refs:
            conn.execute(del_ref, (rid,))
            if target_refs:
                conn.executemany(ins_ref, [(rid, ref_id) for ref_id in target_refs])
        if target_refs:
            n_refs += len(target_refs)

    return n_guessed, n_sections, n_tags, n_refs


def run_full_index(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    batch_size: int = 400,
) -> dict[str, Any]:
    """Full batched incremental indexing pass across all reports + `entity_links` materialization."""
    conn = connect_db(db_path, init_schema=True)
    try:
        ensure_ingest_schema(conn)
        with track_fetch_run(conn, "index", config={"batch_size": batch_size}) as run:
            all_ids = [int(r[0]) for r in conn.execute("SELECT id FROM reports ORDER BY id").fetchall()]
            known_ids = set(all_ids)

            tot_guessed = 0
            tot_sections = 0
            tot_tags = 0
            tot_refs = 0

            for start in range(0, len(all_ids), batch_size):
                chunk_ids = all_ids[start : start + batch_size]
                ph = ",".join("?" for _ in chunk_ids)
                rows = conn.execute(
                    f"""
                    SELECT id, title, weakness, weakness_guess, cwe_id, summary, body
                    FROM reports
                    WHERE id IN ({ph})
                    """,  # nosec B608
                    chunk_ids,
                ).fetchall()

                conn.execute("BEGIN IMMEDIATE")
                try:
                    g, s, t, rf = index_reports_in_tx(conn, rows, known_ids)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

                tot_guessed += g
                tot_sections += s
                tot_tags += t
                tot_refs += rf
                run.items_attempted += len(rows)
                run.items_succeeded += len(rows)
                run.last_cursor = str(chunk_ids[-1])
                run.flush()

            techniques_classified = reindex_null_techniques(conn)
            entity_link_counts = materialize_entity_links(conn)

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "indexed_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        sec_body = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'body'").fetchone()[0]
        sec_sum = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'summary'").fetchone()[0]
        bypass_reports = conn.execute("SELECT COUNT(DISTINCT report_id) FROM report_tags").fetchone()[0]
        return {
            "reports_processed": len(all_ids),
            "weakness_guessed_new": tot_guessed,
            "sections_total": tot_sections,
            "sections_body": sec_body,
            "sections_summary": sec_sum,
            "report_tags": tot_tags,
            "bypass_reports": bypass_reports,
            "report_refs": tot_refs,
            "techniques_classified": techniques_classified,
            "entity_links": entity_link_counts,
        }
    finally:
        conn.close()
