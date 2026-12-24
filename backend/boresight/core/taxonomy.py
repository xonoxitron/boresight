"""Vulnerability taxonomy: exact HexBrainAI class, mention, and title-inference rules.

NOTE: Both `CLASSES` order (SQLI/RCE before INJ) and `TITLE_RULES` order are load-bearing.
`guess_weakness()` returns `""` (empty sentinel) on no match.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple, Union


@dataclass(frozen=True)
class ClassDef:
    id: str
    name: str
    match: Pattern[str]


CLASSES: List[ClassDef] = [
    ClassDef("XSS", "Cross-site Scripting", re.compile(r"cross-site scripting|\bxss\b", re.I)),
    ClassDef("CSRF", "Cross-Site Request Forgery", re.compile(r"cross-site request forgery|\bcsrf\b", re.I)),
    ClassDef("SSRF", "Server-Side Request Forgery", re.compile(r"server-side request forgery|\bssrf\b", re.I)),
    ClassDef("SQLI", "SQL Injection", re.compile(r"sql injection", re.I)),
    ClassDef("IDOR", "Insecure Direct Object Reference", re.compile(r"insecure direct object|\bidor\b", re.I)),
    ClassDef(
        "RCE",
        "Code Execution",
        re.compile(
            r"code injection|command injection|os command|remote code|deserialization|template injection|"
            r"remote file inclusion|unrestricted upload|without integrity check|untrusted control sphere|"
            r"malware|dangerous (method|function)",
            re.I,
        ),
    ),
    ClassDef(
        "TRAV",
        "Path Traversal",
        re.compile(
            r"path traversal|file inclusion|directory traversal|link following|file name or path|"
            r"search path|resource in another sphere",
            re.I,
        ),
    ),
    ClassDef(
        "AUTH",
        "Authentication",
        re.compile(
            r"authentication|brute force|session fixation|password|credential|session expiration|"
            r"2fa|reliance on cookies",
            re.I,
        ),
    ),
    ClassDef(
        "ACL",
        "Access Control",
        re.compile(
            r"access control|authorization|privilege|permission|forced browsing|client-side enforcement|"
            r"untrusted inputs in a security decision|export of android",
            re.I,
        ),
    ),
    ClassDef(
        "INFO",
        "Information Disclosure",
        re.compile(
            r"information disclosure|information exposure|cleartext|sensitive|exposure|privacy|"
            r"plaintext|debug code",
            re.I,
        ),
    ),
    ClassDef("REDIR", "Open Redirect", re.compile(r"open redirect|url redirection", re.I)),
    ClassDef(
        "LOGIC",
        "Business Logic",
        re.compile(
            r"business logic|race condition|time-of-check|toctou|assumed-immutable|expected behavior|"
            r"incorrect comparison|critical state data|partial string comparison",
            re.I,
        ),
    ),
    ClassDef(
        "MEM",
        "Memory Corruption",
        re.compile(
            r"buffer|overflow|underflow|out-of-bounds|use after free|memory|double free|null pointer|"
            r"null termination|integer|uninitialized|type confusion|off-by-one|format string|write-what-where",
            re.I,
        ),
    ),
    ClassDef(
        "DOS",
        "Denial of Service",
        re.compile(
            r"denial of service|resource consumption|uncontrolled recursion|resource exhaustion|"
            r"allocation of resources|throttling|entity expansion|unreachable exit",
            re.I,
        ),
    ),
    ClassDef(
        "INJ",
        "Injection and Smuggling",
        re.compile(
            r"injection|crlf|smuggling|response splitting|xml external|\bxxe\b|input validation|"
            r"neutralization|url encoding|csv file",
            re.I,
        ),
    ),
    ClassDef(
        "CRYPTO",
        "Cryptography",
        re.compile(
            r"cryptograph|certificate|weak|random|\bssl\b|\btls\b|man-in-the-middle|hash|"
            r"encryption|data authenticity|key past|reverse dns",
            re.I,
        ),
    ),
    ClassDef(
        "CONF",
        "Misconfiguration",
        re.compile(
            r"misconfiguration|secure design|ui redress|clickjacking|phishing|spoofing|subdomain takeover|"
            r"cors|origin|logging|obscurity|known vulnerabilities|temporary file|cache poisoning|"
            r"misrepresentation|exceptional conditions|extraneous untrusted",
            re.I,
        ),
    ),
]

OTHER = ClassDef("OTHER", "Other weaknesses", re.compile(r".*"))
CLASS_ORDER = [c.id for c in CLASSES] + [OTHER.id]
CLASS_BY_ID = {c.id: c for c in [*CLASSES, OTHER]}


@lru_cache(maxsize=2048)
def class_of(weakness: Optional[str]) -> ClassDef:
    if not weakness:
        return OTHER
    for c in CLASSES:
        if c.match.search(weakness):
            return c
    return OTHER


MENTIONS: List[Tuple[str, Pattern[str]]] = [
    ("XSS", re.compile(r"\bxss\b|cross.site scripting", re.I)),
    ("CSRF", re.compile(r"\bcsrf\b|cross.site request forgery", re.I)),
    ("SSRF", re.compile(r"\bssrf\b|server.side request forgery", re.I)),
    ("SQLI", re.compile(r"sql injection|\bsqli\b", re.I)),
    ("IDOR", re.compile(r"\bidor\b|insecure direct object", re.I)),
    ("RCE", re.compile(r"\brce\b|remote code execution|command injection|arbitrary code", re.I)),
    ("TRAV", re.compile(r"path traversal|directory traversal|\blfi\b|local file inclusion", re.I)),
    ("AUTH", re.compile(r"account takeover|authentication bypass|2fa bypass|password reset|session hijack", re.I)),
    ("ACL", re.compile(r"privilege escalation|access control|authorization bypass|unauthori[sz]ed access", re.I)),
    ("INFO", re.compile(r"information disclosure|information leak|sensitive (data|information)|\bpii\b", re.I)),
    ("REDIR", re.compile(r"open redirect", re.I)),
    ("LOGIC", re.compile(r"race condition|business logic", re.I)),
    ("MEM", re.compile(r"buffer overflow|use.after.free|out.of.bounds|memory corruption|heap overflow", re.I)),
    ("DOS", re.compile(r"denial of service|\bdos\b", re.I)),
    ("INJ", re.compile(r"\bcrlf\b|request smuggling|\bxxe\b|header injection", re.I)),
    ("CRYPTO", re.compile(r"certificate validation|cryptograph|weak cipher", re.I)),
    ("CONF", re.compile(r"subdomain takeover|clickjacking|misconfigur|\bcors\b", re.I)),
]
MENTION_BY_ID = {cid: rx for cid, rx in MENTIONS}

# Fast C-level literal prefilter + minimal ASCII regex checks for `get_graph()` co-occurrence scan
# (preserves exact MENTIONS semantics while cutting 15,316-report cold scan by >25x).
_RX_XSS = re.compile(r"\bxss\b", re.ASCII)
_RX_XSS_LONG = re.compile(r"cross.site scripting", re.ASCII)
_RX_CSRF = re.compile(r"\bcsrf\b", re.ASCII)
_RX_CSRF_LONG = re.compile(r"cross.site request forgery", re.ASCII)
_RX_SSRF = re.compile(r"\bssrf\b", re.ASCII)
_RX_SSRF_LONG = re.compile(r"server.side request forgery", re.ASCII)
_RX_SQLI = re.compile(r"\bsqli\b", re.ASCII)
_RX_IDOR = re.compile(r"\bidor\b", re.ASCII)
_RX_RCE = re.compile(r"\brce\b", re.ASCII)
_RX_LFI = re.compile(r"\blfi\b", re.ASCII)
_RX_UNAUTH = re.compile(r"unauthori[sz]ed access", re.ASCII)
_RX_PII = re.compile(r"\bpii\b", re.ASCII)
_RX_UAF = re.compile(r"use.after.free", re.ASCII)
_RX_OOB = re.compile(r"out.of.bounds", re.ASCII)
_RX_DOS = re.compile(r"\bdos\b", re.ASCII)
_RX_CRLF = re.compile(r"\bcrlf\b", re.ASCII)
_RX_XXE = re.compile(r"\bxxe\b", re.ASCII)
_RX_CORS = re.compile(r"\bcors\b", re.ASCII)


def find_mentioned_classes(hay_lower: str, skip_class_id: str) -> List[str]:
    """Return class IDs mentioned in lowercased text with exact MENTIONS parity."""
    out: List[str] = []
    h = hay_lower

    if skip_class_id != "XSS":
        if ("xss" in h and _RX_XSS.search(h) is not None) or (
            "scripting" in h and _RX_XSS_LONG.search(h) is not None
        ):
            out.append("XSS")

    if skip_class_id != "CSRF":
        if ("csrf" in h and _RX_CSRF.search(h) is not None) or (
            "request forgery" in h and _RX_CSRF_LONG.search(h) is not None
        ):
            out.append("CSRF")

    if skip_class_id != "SSRF":
        if ("ssrf" in h and _RX_SSRF.search(h) is not None) or (
            "request forgery" in h and _RX_SSRF_LONG.search(h) is not None
        ):
            out.append("SSRF")

    if skip_class_id != "SQLI":
        if "sql injection" in h or ("sqli" in h and _RX_SQLI.search(h) is not None):
            out.append("SQLI")

    if skip_class_id != "IDOR":
        if "insecure direct object" in h or ("idor" in h and _RX_IDOR.search(h) is not None):
            out.append("IDOR")

    if skip_class_id != "RCE":
        if (
            "remote code execution" in h
            or "command injection" in h
            or "arbitrary code" in h
            or ("rce" in h and _RX_RCE.search(h) is not None)
        ):
            out.append("RCE")

    if skip_class_id != "TRAV":
        if (
            "path traversal" in h
            or "directory traversal" in h
            or "local file inclusion" in h
            or ("lfi" in h and _RX_LFI.search(h) is not None)
        ):
            out.append("TRAV")

    if skip_class_id != "AUTH":
        if (
            "account takeover" in h
            or "authentication bypass" in h
            or "2fa bypass" in h
            or "password reset" in h
            or "session hijack" in h
        ):
            out.append("AUTH")

    if skip_class_id != "ACL":
        if (
            "privilege escalation" in h
            or "access control" in h
            or "authorization bypass" in h
            or ("unauthori" in h and _RX_UNAUTH.search(h) is not None)
        ):
            out.append("ACL")

    if skip_class_id != "INFO":
        if (
            "information disclosure" in h
            or "information leak" in h
            or "sensitive data" in h
            or "sensitive information" in h
            or ("pii" in h and _RX_PII.search(h) is not None)
        ):
            out.append("INFO")

    if skip_class_id != "REDIR" and "open redirect" in h:
        out.append("REDIR")

    if skip_class_id != "LOGIC" and ("race condition" in h or "business logic" in h):
        out.append("LOGIC")

    if skip_class_id != "MEM":
        if (
            "buffer overflow" in h
            or "heap overflow" in h
            or "memory corruption" in h
            or ("after" in h and _RX_UAF.search(h) is not None)
            or ("bounds" in h and _RX_OOB.search(h) is not None)
        ):
            out.append("MEM")

    if skip_class_id != "DOS":
        if "denial of service" in h or ("dos" in h and _RX_DOS.search(h) is not None):
            out.append("DOS")

    if skip_class_id != "INJ":
        if (
            "request smuggling" in h
            or "header injection" in h
            or ("crlf" in h and _RX_CRLF.search(h) is not None)
            or ("xxe" in h and _RX_XXE.search(h) is not None)
        ):
            out.append("INJ")

    if skip_class_id != "CRYPTO":
        if "certificate validation" in h or "cryptograph" in h or "weak cipher" in h:
            out.append("CRYPTO")

    if skip_class_id != "CONF":
        if (
            "subdomain takeover" in h
            or "clickjacking" in h
            or "misconfigur" in h
            or ("cors" in h and _RX_CORS.search(h) is not None)
        ):
            out.append("CONF")

    return out


SEVERITIES: Tuple[str, ...] = ("none", "low", "medium", "high", "critical")
_SEV_MAP = {s: i for i, s in enumerate(SEVERITIES)}


def sev_index(s: Optional[str]) -> int:
    if not s:
        return 0
    return _SEV_MAP.get(s.lower().strip(), 0)


TITLE_RULES: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"(stored|persistent).{0,20}(xss|cross.?site scripting)|(xss|cross.?site scripting).{0,20}(stored|persistent)", re.I), "Cross-site Scripting (XSS) - Stored"),
    (re.compile(r"reflected.{0,20}(xss|cross.?site scripting)|(xss|cross.?site scripting).{0,20}reflected", re.I), "Cross-site Scripting (XSS) - Reflected"),
    (re.compile(r"dom.{0,12}(xss|cross.?site scripting)", re.I), "Cross-site Scripting (XSS) - DOM"),
    (re.compile(r"\bxss\b|cross.?site scripting|html injection|script injection", re.I), "Cross-site Scripting (XSS) - Generic"),
    (re.compile(r"\bcsrf\b|\bxsrf\b|cross.?site request forgery", re.I), "Cross-Site Request Forgery (CSRF)"),
    (re.compile(r"\bssrf\b|server.?side request forgery", re.I), "Server-Side Request Forgery (SSRF)"),
    (re.compile(r"sql injection|\bsqli\b", re.I), "SQL Injection"),
    (re.compile(r"\bidor\b|insecure direct object", re.I), "Insecure Direct Object Reference (IDOR)"),
    (re.compile(r"open redirect|unvalidated redirect|url redirect|redirection", re.I), "Open Redirect"),
    (re.compile(r"request smuggling", re.I), "HTTP Request Smuggling"),
    (re.compile(r"\bcrlf\b|header injection|response splitting", re.I), "CRLF Injection"),
    (re.compile(r"\bxxe\b|xml external", re.I), "XML External Entities (XXE)"),
    (re.compile(r"\brce\b|remote code execution|code execution|command injection|command execution|arbitrary code", re.I), "Code Injection"),
    (re.compile(r"path traversal|directory traversal|\blfi\b|local file|arbitrary file (read|access)", re.I), "Path Traversal"),
    (re.compile(r"click.?jacking|x-frame-options|ui redress", re.I), "UI Redressing (Clickjacking)"),
    (re.compile(r"brute.?force|rate.?limit|captcha|lockout", re.I), "Improper Restriction of Authentication Attempts"),
    (re.compile(r"privilege escalation|escalat", re.I), "Privilege Escalation"),
    (re.compile(r"2fa|two.?factor|password|log.?in|sign.?in|authenticat|session|oauth|account takeover|token", re.I), "Improper Authentication - Generic"),
    (re.compile(r"access control|unauthori[sz]ed|permission|authorization|without (permission|being)|restricted|private|can (view|read|see|delete|edit|modify|access)|(?:access|permission|authorization|authz|role|paywall|restriction|acl|admin|visibility|privacy).{0,16}bypass|bypass.{0,16}(?:access|permission|authorization|authz|role|paywall|restriction|acl|admin|visibility|privacy)", re.I), "Improper Access Control - Generic"),
    (re.compile(r"subdomain takeover|\bspf\b|dmarc|\bdns\b|misconfig|\bcors\b|missing .{0,30}(header|flag)|security headers?|hsts|cookie", re.I), "Misconfiguration"),
    (re.compile(r"ssl|tls|certificate|crypto|cipher|heartbleed|poodle|\bmitm\b", re.I), "Cryptographic Issues - Generic"),
    (re.compile(r"overflow|out.of.bounds|use.after.free|memory corruption|heap|segfault|double free|null pointer|oob", re.I), "Memory Corruption - Generic"),
    (re.compile(r"denial of service|\bdos\b|\bddos\b|crash|resource exhaustion|infinite loop|hang", re.I), "Uncontrolled Resource Consumption"),
    (re.compile(r"race condition|business logic|logic (flaw|error|bug)|payment|price|coupon|free |unlimited", re.I), "Business Logic Errors"),
    (re.compile(r"disclos|leak|expos|sensitive|information|enumerat|visible|reveal", re.I), "Information Disclosure"),
    (re.compile(r"spoof|phishing|homograph|tabnabbing|content injection|text injection", re.I), "Violation of Secure Design Principles"),
    (re.compile(r"injection", re.I), "Code Injection"),
]


def guess_weakness(title: str, body: Optional[str] = None) -> str:
    """Infer HackerOne weakness name from title, with optional first-500-char body fallback."""
    if title:
        for rx, name in TITLE_RULES:
            if rx.search(title):
                return name
    if body:
        snippet = body[:500]
        for rx, name in TITLE_RULES:
            if rx.search(snippet):
                return name
    return ""


# Authoritative MITRE CWE mapping for canonical HackerOne weakness names (NOT H1 weakness.id!).
WEAKNESS_TO_CWE: Dict[str, str] = {
    # Core canonical H1 weaknesses
    "Cross-site Scripting (XSS) - Generic": "CWE-79",
    "Cross-site Scripting (XSS) - Stored": "CWE-79",
    "Cross-site Scripting (XSS) - Reflected": "CWE-79",
    "Cross-site Scripting (XSS) - DOM": "CWE-79",
    "Cross-Site Scripting (XSS)": "CWE-79",
    "Improper Neutralization of Input During Web Page Generation": "CWE-79",
    "Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)": "CWE-80",
    "Cross-Site Request Forgery (CSRF)": "CWE-352",
    "Server-Side Request Forgery (SSRF)": "CWE-918",
    "SQL Injection": "CWE-89",
    "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')": "CWE-89",
    "Insecure Direct Object Reference (IDOR)": "CWE-639",
    "Path Traversal": "CWE-22",
    "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')": "CWE-22",
    "Path Traversal: '.../...//'": "CWE-35",
    "External Control of File Name or Path": "CWE-73",
    "OS Command Injection": "CWE-78",
    "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')": "CWE-78",
    "Command Injection - Generic": "CWE-77",
    "Code Injection": "CWE-94",
    "Improper Control of Generation of Code ('Code Injection')": "CWE-94",
    "Resource Injection": "CWE-99",
    "Remote File Inclusion": "CWE-98",
    "LDAP Injection": "CWE-90",
    "XML Injection": "CWE-91",
    "XML External Entities (XXE)": "CWE-611",
    "Improper Restriction of XML External Entity Reference": "CWE-611",
    "HTTP Request Smuggling": "CWE-444",
    "Web Cache Poisoning": "CWE-444",
    "CRLF Injection": "CWE-93",
    "HTTP Response Splitting": "CWE-113",
    "Server-Side Template Injection": "CWE-1336",
    "Open Redirect": "CWE-601",
    "Information Disclosure": "CWE-200",
    "Exposure of Sensitive Information to an Unauthorized Actor": "CWE-200",
    "Information Exposure Through Sent Data": "CWE-201",
    "Information Exposure Through an Error Message": "CWE-209",
    "Information Exposure Through Debug Information": "CWE-215",
    "Information Exposure Through Directory Listing": "CWE-548",
    "File and Directory Information Exposure": "CWE-538",
    "Privacy Violation": "CWE-359",
    "Exposure of Data Element to Wrong Session": "CWE-488",
    "LLM06: Sensitive Information Disclosure": "CWE-200",
    "Improper Access Control - Generic": "CWE-284",
    "Improper Authorization": "CWE-285",
    "Missing Authorization": "CWE-862",
    "Incorrect Authorization": "CWE-863",
    "Privilege Escalation": "CWE-269",
    "Improper Privilege Management": "CWE-269",
    "Improper Handling of Insufficient Permissions or Privileges": "CWE-280",
    "Forced Browsing": "CWE-425",
    "Client-Side Enforcement of Server-Side Security": "CWE-602",
    "Reliance on Untrusted Inputs in a Security Decision": "CWE-807",
    "Reliance on Cookies without Validation and Integrity Checking in a Security Decision": "CWE-784",
    "Improper Authentication - Generic": "CWE-287",
    "Authentication Bypass": "CWE-287",
    "Authentication Bypass Using an Alternate Path or Channel": "CWE-288",
    "Authentication Bypass by Primary Weakness": "CWE-305",
    "Missing Authentication for Critical Function": "CWE-306",
    "Missing Critical Step in Authentication": "CWE-304",
    "Improper Restriction of Authentication Attempts": "CWE-307",
    "Weak Password Recovery Mechanism for Forgotten Password": "CWE-640",
    "Unverified Password Change": "CWE-620",
    "Session Fixation": "CWE-384",
    "Insufficient Session Expiration": "CWE-613",
    "Insufficiently Protected Credentials": "CWE-522",
    "Use of Hard-coded Credentials": "CWE-798",
    "Use of Hard-coded Cryptographic Key": "CWE-321",
    "Password in Configuration File": "CWE-260",
    "Plaintext Storage of a Password": "CWE-256",
    "Storing Passwords in a Recoverable Format": "CWE-257",
    "Weak Cryptography for Passwords": "CWE-261",
    "Cleartext Storage of Sensitive Information": "CWE-312",
    "Cleartext Transmission of Sensitive Information": "CWE-319",
    "Insecure Storage of Sensitive Information": "CWE-922",
    "Missing Encryption of Sensitive Data": "CWE-311",
    "Cryptographic Issues - Generic": "CWE-310",
    "Use of a Broken or Risky Cryptographic Algorithm": "CWE-327",
    "Inadequate Encryption Strength": "CWE-326",
    "Missing Required Cryptographic Step": "CWE-325",
    "Reusing a Nonce, Key Pair in Encryption": "CWE-323",
    "Use of a Key Past its Expiration Date": "CWE-324",
    "Use of Insufficiently Random Values": "CWE-330",
    "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)": "CWE-338",
    "Improper Certificate Validation": "CWE-295",
    "Improper Following of a Certificate's Chain of Trust": "CWE-296",
    "Improper Validation of Certificate with Host Mismatch": "CWE-297",
    "Improper Check for Certificate Revocation": "CWE-299",
    "Man-in-the-Middle": "CWE-300",
    "Business Logic Errors": "CWE-840",
    "Race Condition": "CWE-362",
    "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')": "CWE-362",
    "Time-of-check Time-of-use (TOCTOU) Race Condition": "CWE-367",
    "Modification of Assumed-Immutable Data (MAID)": "CWE-471",
    "UI Redressing (Clickjacking)": "CWE-1021",
    "Uncontrolled Resource Consumption": "CWE-400",
    "Denial of Service": "CWE-400",
    "Allocation of Resources Without Limits or Throttling": "CWE-770",
    "Uncontrolled Recursion": "CWE-674",
    "Missing Release of Resource after Effective Lifetime": "CWE-772",
    "Memory Corruption - Generic": "CWE-119",
    "Classic Buffer Overflow": "CWE-120",
    "Stack Overflow": "CWE-121",
    "Heap Overflow": "CWE-122",
    "Write-what-where Condition": "CWE-123",
    "Buffer Underflow": "CWE-124",
    "Out-of-bounds Read": "CWE-125",
    "Buffer Over-read": "CWE-126",
    "Out-of-bounds Write": "CWE-787",
    "Array Index Underflow": "CWE-129",
    "Incorrect Calculation of Buffer Size": "CWE-131",
    "Use of Externally-Controlled Format String": "CWE-134",
    "Improper Null Termination": "CWE-170",
    "Integer Overflow": "CWE-190",
    "Integer Underflow": "CWE-191",
    "Off-by-one Error": "CWE-193",
    "Double Free": "CWE-415",
    "Use After Free": "CWE-416",
    "NULL Pointer Dereference": "CWE-476",
    "Type Confusion": "CWE-843",
    "Use of Uninitialized Resource": "CWE-908",
    "Deserialization of Untrusted Data": "CWE-502",
    "Unrestricted Upload of File with Dangerous Type": "CWE-434",
    "Improper Input Validation": "CWE-20",
    "Failure to Sanitize Special Elements into a Different Plane (Special Element Injection)": "CWE-75",
    "Improper Neutralization of Escape, Meta, or Control Sequences": "CWE-150",
    "Improper Handling of URL Encoding": "CWE-177",
    "Improper Handling of URL Encoding (Hex Encoding)": "CWE-177",
    "Improper Neutralization of HTTP Headers for Scripting Syntax": "CWE-644",
    "Improper Neutralization of Formula Elements in a CSV File": "CWE-1236",
    "Misconfiguration": "CWE-16",
    "Violation of Secure Design Principles": "CWE-657",
    "Security Through Obscurity": "CWE-656",
    "Insufficient Logging": "CWE-778",
    "Phishing": "CWE-451",
    "User Interface (UI) Misrepresentation of Critical Information": "CWE-451",
    "Origin Validation Error": "CWE-346",
    "Permissive Cross-domain Policy with Untrusted Domains": "CWE-942",
    "Subdomain Takeover": "CWE-350",
    "Prototype Pollution": "CWE-1321",
    "Externally Controlled Reference to a Resource in Another Sphere": "CWE-610",
    "Exposure of Resource to Wrong Sphere": "CWE-668",
    "Use of Incorrectly-Resolved Name or Reference": "CWE-706",
    "Improper Check or Handling of Exceptional Conditions": "CWE-755",
    "Insecure Temporary File": "CWE-377",
    "Uncontrolled Search Path Element": "CWE-427",
    "Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')": "CWE-470",
    "Malware": "CWE-506",
    "Embedded Malicious Code": "CWE-506",
    # Missing official HackerOne & OWASP LLM Top 10 weaknesses (ENG-P1-06)
    "LLM01: Prompt Injection": "CWE-1427",
    "Prompt Injection": "CWE-1427",
    "LLM02: Insecure Output Handling": "CWE-116",
    "LLM03: Training Data Poisoning": "CWE-20",
    "LLM04: Model Denial of Service": "CWE-400",
    "LLM05: Supply Chain Vulnerabilities": "CWE-1357",
    "LLM07: Insecure Plugin Design": "CWE-284",
    "LLM08: Excessive Agency": "CWE-269",
    "LLM09: Overreliance": "CWE-754",
    "LLM10: Model Theft": "CWE-200",
    "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')": "CWE-95",
    "Eval Injection": "CWE-95",
    "External Control of Critical State Data": "CWE-642",
    "Improper Handling of Highly Compressed Data (Data Amplification)": "CWE-409",
    "Data Amplification": "CWE-409",
    "File Manipulation": "CWE-73",
    "Expected Behavior Violation": "CWE-440",
    "Improper Validation of Syntactic Correctness of Input": "CWE-1286",
    "Improper Neutralization of Value Delimiters": "CWE-140",
}

_WEAKNESS_TO_CWE_LOWER: Dict[str, str] = {k.lower(): v for k, v in WEAKNESS_TO_CWE.items()}

# Canonical CWE -> Boresight taxonomy class ID mapping for deterministic classification
# of MITRE-CWE, MITRE-CAPEC, CVEs, and H1 reports.
_EXPLICIT_CWE_TO_CLASS: Dict[str, str] = {
    # XSS
    "CWE-79": "XSS", "CWE-80": "XSS", "CWE-81": "XSS", "CWE-83": "XSS",
    "CWE-84": "XSS", "CWE-85": "XSS", "CWE-86": "XSS", "CWE-87": "XSS",
    # CSRF / SSRF / SQLI / IDOR / REDIR
    "CWE-352": "CSRF",
    "CWE-918": "SSRF",
    "CWE-89": "SQLI", "CWE-564": "SQLI",
    "CWE-639": "IDOR",
    "CWE-601": "REDIR",
    # RCE / Code Execution
    "CWE-77": "RCE", "CWE-78": "RCE", "CWE-88": "RCE", "CWE-94": "RCE",
    "CWE-95": "RCE", "CWE-96": "RCE", "CWE-97": "RCE", "CWE-98": "RCE",
    "CWE-434": "RCE", "CWE-470": "RCE", "CWE-502": "RCE", "CWE-506": "RCE",
    "CWE-507": "RCE", "CWE-508": "RCE", "CWE-509": "RCE", "CWE-510": "RCE",
    "CWE-511": "RCE", "CWE-512": "RCE", "CWE-829": "RCE", "CWE-913": "RCE",
    "CWE-917": "RCE", "CWE-1336": "RCE",
    # Path Traversal / File Manipulation
    "CWE-22": "TRAV", "CWE-23": "TRAV", "CWE-24": "TRAV", "CWE-25": "TRAV",
    "CWE-26": "TRAV", "CWE-27": "TRAV", "CWE-28": "TRAV", "CWE-29": "TRAV",
    "CWE-30": "TRAV", "CWE-31": "TRAV", "CWE-32": "TRAV", "CWE-33": "TRAV",
    "CWE-34": "TRAV", "CWE-35": "TRAV", "CWE-36": "TRAV", "CWE-37": "TRAV",
    "CWE-38": "TRAV", "CWE-39": "TRAV", "CWE-40": "TRAV", "CWE-41": "TRAV",
    "CWE-59": "TRAV", "CWE-61": "TRAV", "CWE-62": "TRAV", "CWE-64": "TRAV",
    "CWE-65": "TRAV", "CWE-73": "TRAV", "CWE-426": "TRAV", "CWE-427": "TRAV",
    "CWE-610": "TRAV", "CWE-706": "TRAV",
    # Authentication
    "CWE-256": "AUTH", "CWE-257": "AUTH", "CWE-259": "AUTH", "CWE-260": "AUTH",
    "CWE-261": "AUTH", "CWE-287": "AUTH", "CWE-288": "AUTH", "CWE-289": "AUTH",
    "CWE-290": "AUTH", "CWE-294": "AUTH", "CWE-302": "AUTH", "CWE-303": "AUTH",
    "CWE-304": "AUTH", "CWE-305": "AUTH", "CWE-306": "AUTH", "CWE-307": "AUTH",
    "CWE-308": "AUTH", "CWE-309": "AUTH", "CWE-345": "AUTH", "CWE-347": "AUTH",
    "CWE-384": "AUTH", "CWE-521": "AUTH", "CWE-522": "AUTH", "CWE-523": "AUTH",
    "CWE-613": "AUTH", "CWE-620": "AUTH", "CWE-640": "AUTH", "CWE-784": "AUTH",
    "CWE-798": "AUTH", "CWE-1390": "AUTH",
    # Access Control
    "CWE-250": "ACL", "CWE-266": "ACL", "CWE-267": "ACL", "CWE-268": "ACL",
    "CWE-269": "ACL", "CWE-270": "ACL", "CWE-271": "ACL", "CWE-272": "ACL",
    "CWE-273": "ACL", "CWE-274": "ACL", "CWE-276": "ACL", "CWE-277": "ACL",
    "CWE-278": "ACL", "CWE-279": "ACL", "CWE-280": "ACL", "CWE-281": "ACL",
    "CWE-282": "ACL", "CWE-283": "ACL", "CWE-284": "ACL", "CWE-285": "ACL",
    "CWE-286": "ACL", "CWE-425": "ACL", "CWE-602": "ACL", "CWE-668": "ACL",
    "CWE-732": "ACL", "CWE-807": "ACL", "CWE-862": "ACL", "CWE-863": "ACL",
    "CWE-926": "ACL",
    # Information Disclosure
    "CWE-200": "INFO", "CWE-201": "INFO", "CWE-202": "INFO", "CWE-203": "INFO",
    "CWE-204": "INFO", "CWE-205": "INFO", "CWE-208": "INFO", "CWE-209": "INFO",
    "CWE-210": "INFO", "CWE-211": "INFO", "CWE-212": "INFO", "CWE-213": "INFO",
    "CWE-214": "INFO", "CWE-215": "INFO", "CWE-312": "INFO", "CWE-313": "INFO",
    "CWE-314": "INFO", "CWE-315": "INFO", "CWE-316": "INFO", "CWE-317": "INFO",
    "CWE-318": "INFO", "CWE-319": "INFO", "CWE-359": "INFO", "CWE-488": "INFO",
    "CWE-489": "INFO", "CWE-497": "INFO", "CWE-524": "INFO", "CWE-525": "INFO",
    "CWE-526": "INFO", "CWE-527": "INFO", "CWE-528": "INFO", "CWE-529": "INFO",
    "CWE-530": "INFO", "CWE-532": "INFO", "CWE-535": "INFO", "CWE-536": "INFO",
    "CWE-537": "INFO", "CWE-538": "INFO", "CWE-539": "INFO", "CWE-540": "INFO",
    "CWE-541": "INFO", "CWE-548": "INFO", "CWE-598": "INFO", "CWE-615": "INFO",
    "CWE-922": "INFO", "CWE-1004": "INFO", "CWE-1275": "INFO",
    # Business Logic / Race Conditions
    "CWE-362": "LOGIC", "CWE-363": "LOGIC", "CWE-364": "LOGIC", "CWE-365": "LOGIC",
    "CWE-366": "LOGIC", "CWE-367": "LOGIC", "CWE-368": "LOGIC", "CWE-440": "LOGIC",
    "CWE-471": "LOGIC", "CWE-472": "LOGIC", "CWE-642": "LOGIC", "CWE-667": "LOGIC",
    "CWE-820": "LOGIC", "CWE-821": "LOGIC", "CWE-837": "LOGIC", "CWE-840": "LOGIC",
    "CWE-841": "LOGIC", "CWE-1023": "LOGIC", "CWE-1024": "LOGIC", "CWE-1025": "LOGIC",
    # Memory Corruption
    "CWE-119": "MEM", "CWE-120": "MEM", "CWE-121": "MEM", "CWE-122": "MEM",
    "CWE-123": "MEM", "CWE-124": "MEM", "CWE-125": "MEM", "CWE-126": "MEM",
    "CWE-127": "MEM", "CWE-128": "MEM", "CWE-129": "MEM", "CWE-130": "MEM",
    "CWE-131": "MEM", "CWE-134": "MEM", "CWE-135": "MEM", "CWE-170": "MEM",
    "CWE-190": "MEM", "CWE-191": "MEM", "CWE-192": "MEM", "CWE-193": "MEM",
    "CWE-194": "MEM", "CWE-195": "MEM", "CWE-196": "MEM", "CWE-197": "MEM",
    "CWE-242": "MEM", "CWE-415": "MEM", "CWE-416": "MEM", "CWE-457": "MEM",
    "CWE-465": "MEM", "CWE-466": "MEM", "CWE-467": "MEM", "CWE-468": "MEM",
    "CWE-469": "MEM", "CWE-476": "MEM", "CWE-562": "MEM", "CWE-587": "MEM",
    "CWE-590": "MEM", "CWE-665": "MEM", "CWE-680": "MEM", "CWE-681": "MEM",
    "CWE-682": "MEM", "CWE-704": "MEM", "CWE-761": "MEM", "CWE-762": "MEM",
    "CWE-763": "MEM", "CWE-787": "MEM", "CWE-788": "MEM", "CWE-805": "MEM",
    "CWE-806": "MEM", "CWE-822": "MEM", "CWE-823": "MEM", "CWE-824": "MEM",
    "CWE-825": "MEM", "CWE-843": "MEM", "CWE-908": "MEM", "CWE-909": "MEM",
    # Denial of Service / Resource Exhaustion
    "CWE-400": "DOS", "CWE-401": "DOS", "CWE-404": "DOS", "CWE-405": "DOS",
    "CWE-406": "DOS", "CWE-407": "DOS", "CWE-408": "DOS", "CWE-409": "DOS",
    "CWE-410": "DOS", "CWE-674": "DOS", "CWE-770": "DOS", "CWE-771": "DOS",
    "CWE-772": "DOS", "CWE-774": "DOS", "CWE-775": "DOS", "CWE-776": "DOS",
    "CWE-789": "DOS", "CWE-834": "DOS", "CWE-835": "DOS", "CWE-1050": "DOS",
    "CWE-1333": "DOS",
    # Injection & Smuggling
    "CWE-20": "INJ", "CWE-74": "INJ", "CWE-75": "INJ", "CWE-76": "INJ",
    "CWE-90": "INJ", "CWE-91": "INJ", "CWE-93": "INJ", "CWE-99": "INJ",
    "CWE-113": "INJ", "CWE-116": "INJ", "CWE-117": "INJ", "CWE-138": "INJ",
    "CWE-140": "INJ", "CWE-141": "INJ", "CWE-142": "INJ", "CWE-147": "INJ",
    "CWE-148": "INJ", "CWE-149": "INJ", "CWE-150": "INJ", "CWE-177": "INJ",
    "CWE-444": "INJ", "CWE-611": "INJ", "CWE-643": "INJ", "CWE-644": "INJ",
    "CWE-652": "INJ", "CWE-943": "INJ", "CWE-1236": "INJ", "CWE-1286": "INJ",
    "CWE-1321": "INJ", "CWE-1427": "INJ",
    # Cryptography
    "CWE-295": "CRYPTO", "CWE-296": "CRYPTO", "CWE-297": "CRYPTO", "CWE-298": "CRYPTO",
    "CWE-299": "CRYPTO", "CWE-300": "CRYPTO", "CWE-310": "CRYPTO", "CWE-311": "CRYPTO",
    "CWE-320": "CRYPTO", "CWE-321": "CRYPTO", "CWE-322": "CRYPTO", "CWE-323": "CRYPTO",
    "CWE-324": "CRYPTO", "CWE-325": "CRYPTO", "CWE-326": "CRYPTO", "CWE-327": "CRYPTO",
    "CWE-328": "CRYPTO", "CWE-329": "CRYPTO", "CWE-330": "CRYPTO", "CWE-331": "CRYPTO",
    "CWE-332": "CRYPTO", "CWE-334": "CRYPTO", "CWE-335": "CRYPTO", "CWE-336": "CRYPTO",
    "CWE-337": "CRYPTO", "CWE-338": "CRYPTO", "CWE-340": "CRYPTO", "CWE-341": "CRYPTO",
    "CWE-344": "CRYPTO", "CWE-349": "CRYPTO", "CWE-757": "CRYPTO", "CWE-759": "CRYPTO",
    "CWE-760": "CRYPTO", "CWE-916": "CRYPTO",
    # Misconfiguration / Design / Supply Chain
    "CWE-16": "CONF", "CWE-346": "CONF", "CWE-350": "CONF", "CWE-377": "CONF",
    "CWE-378": "CONF", "CWE-379": "CONF", "CWE-451": "CONF", "CWE-614": "CONF",
    "CWE-656": "CONF", "CWE-657": "CONF", "CWE-693": "CONF", "CWE-754": "CONF",
    "CWE-755": "CONF", "CWE-778": "CONF", "CWE-942": "CONF", "CWE-1007": "CONF",
    "CWE-1021": "CONF", "CWE-1022": "CONF", "CWE-1104": "CONF", "CWE-1188": "CONF",
    "CWE-1357": "CONF",
}

CWE_TO_CLASS: Dict[str, str] = dict(_EXPLICIT_CWE_TO_CLASS)
for _w_name, _cwe_code in WEAKNESS_TO_CWE.items():
    if _cwe_code not in CWE_TO_CLASS:
        _cid = class_of(_w_name).id
        if _cid != OTHER.id:
            CWE_TO_CLASS[_cwe_code] = _cid

_CWE_NUM_RE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.I)


def class_for_cwe(cwe_id: Optional[Union[str, int]]) -> Optional[str]:
    """Return canonical Boresight class ID (e.g. 'SSRF', 'XSS') for a MITRE CWE identifier."""
    if cwe_id is None:
        return None
    raw = str(cwe_id).strip()
    if not raw:
        return None
    m = _CWE_NUM_RE.match(raw)
    if not m:
        return None
    key = f"CWE-{int(m.group(1))}"
    return CWE_TO_CLASS.get(key)


@lru_cache(maxsize=1)
def taxonomy_signature() -> str:
    """Deterministic digest of taxonomy classification rules (for automatic re-evaluation)."""
    h = hashlib.sha256()
    for c in CLASSES:
        h.update(f"C:{c.id}:{c.match.pattern}\n".encode("utf-8"))
    for rx, name in TITLE_RULES:
        h.update(f"T:{name}:{rx.pattern}\n".encode("utf-8"))
    for wname, cwe in sorted(WEAKNESS_TO_CWE.items()):
        h.update(f"W:{wname}:{cwe}\n".encode("utf-8"))
    return h.hexdigest()[:16]


def cwe_for_weakness(weakness: Optional[str]) -> Optional[str]:
    """Return canonical MITRE 'CWE-NNN' for a HackerOne weakness name."""
    if not weakness:
        return None
    s = weakness.strip()
    if not s:
        return None
    return WEAKNESS_TO_CWE.get(s) or _WEAKNESS_TO_CWE_LOWER.get(s.lower())


STATUSES: List[Tuple[str, str, str]] = [
    ("valid", "Valid", "resolved"),
    ("informative", "Informative", "informative"),
    ("na", "N/A", "not-applicable"),
    ("duplicate", "Duplicate", "duplicate"),
    ("spam", "Spam", "spam"),
]
_STATUS_BY_SUBSTATE = {sub: label for _k, label, sub in STATUSES}


def status_label(substate: Optional[str]) -> Optional[str]:
    if not substate:
        return None
    return _STATUS_BY_SUBSTATE.get(substate)
