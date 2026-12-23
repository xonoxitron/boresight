export type ClassDef = { id: string; name: string; match: RegExp };

export const CLASSES: ClassDef[] = [
  { id: "XSS", name: "Cross-site Scripting", match: /cross-site scripting|\bxss\b/i },
  { id: "CSRF", name: "Cross-Site Request Forgery", match: /cross-site request forgery|\bcsrf\b/i },
  { id: "SSRF", name: "Server-Side Request Forgery", match: /server-side request forgery|\bssrf\b/i },
  { id: "SQLI", name: "SQL Injection", match: /sql injection/i },
  { id: "IDOR", name: "Insecure Direct Object Reference", match: /insecure direct object|\bidor\b/i },
  {
    id: "RCE",
    name: "Code Execution",
    match: /code injection|command injection|os command|remote code|deserialization|template injection|remote file inclusion|unrestricted upload|without integrity check|untrusted control sphere|malware|dangerous (method|function)/i,
  },
  {
    id: "TRAV",
    name: "Path Traversal",
    match: /path traversal|file inclusion|directory traversal|link following|file name or path|search path|resource in another sphere/i,
  },
  {
    id: "AUTH",
    name: "Authentication",
    match: /authentication|brute force|session fixation|password|credential|session expiration|2fa|reliance on cookies/i,
  },
  {
    id: "ACL",
    name: "Access Control",
    match: /access control|authorization|privilege|permission|forced browsing|client-side enforcement|untrusted inputs in a security decision|export of android/i,
  },
  {
    id: "INFO",
    name: "Information Disclosure",
    match: /information disclosure|information exposure|cleartext|sensitive|exposure|privacy|plaintext|debug code/i,
  },
  { id: "REDIR", name: "Open Redirect", match: /open redirect|url redirection/i },
  {
    id: "LOGIC",
    name: "Business Logic",
    match: /business logic|race condition|time-of-check|toctou|assumed-immutable|expected behavior|incorrect comparison|critical state data|partial string comparison/i,
  },
  {
    id: "MEM",
    name: "Memory Corruption",
    match: /buffer|overflow|underflow|out-of-bounds|use after free|memory|double free|null pointer|null termination|integer|uninitialized|type confusion|off-by-one|format string|write-what-where/i,
  },
  {
    id: "DOS",
    name: "Denial of Service",
    match: /denial of service|resource consumption|uncontrolled recursion|resource exhaustion|allocation of resources|throttling|entity expansion|unreachable exit/i,
  },
  {
    id: "INJ",
    name: "Injection and Smuggling",
    match: /injection|crlf|smuggling|response splitting|xml external|\bxxe\b|input validation|neutralization|url encoding|csv file/i,
  },
  {
    id: "CRYPTO",
    name: "Cryptography",
    match: /cryptograph|certificate|weak|random|\bssl\b|\btls\b|man-in-the-middle|hash|encryption|data authenticity|key past|reverse dns/i,
  },
  {
    id: "CONF",
    name: "Misconfiguration",
    match: /misconfiguration|secure design|ui redress|clickjacking|phishing|spoofing|subdomain takeover|cors|origin|logging|obscurity|known vulnerabilities|temporary file|cache poisoning|misrepresentation|exceptional conditions|extraneous untrusted/i,
  },
];

export const OTHER: ClassDef = { id: "OTHER", name: "Other weaknesses", match: /.*/ };

export function classOf(weakness: string | null | undefined): ClassDef {
  if (!weakness) return OTHER;
  return CLASSES.find((c) => c.match.test(weakness)) ?? OTHER;
}

export const SEVERITIES = ["none", "low", "medium", "high", "critical"] as const;
export type SeverityName = (typeof SEVERITIES)[number];

export const sevIndex = (s: string | null | undefined): number =>
  Math.max(0, SEVERITIES.indexOf(((s || "none").toLowerCase()) as SeverityName));

export const STATUSES: [key: string, label: string, substate: string][] = [
  ["valid", "Valid", "resolved"],
  ["informative", "Informative", "informative"],
  ["na", "N/A", "not-applicable"],
  ["duplicate", "Duplicate", "duplicate"],
  ["spam", "Spam", "spam"],
];

export const statusLabel = (substate: string | null | undefined): string | null => {
  if (!substate) return null;
  return STATUSES.find((x) => x[2] === substate || x[0] === substate)?.[1] ?? substate;
};

export type DefenceMeta = { id: string; name: string; about: string };

export const DEFENCES: DefenceMeta[] = [
  { id: "waf", name: "WAF", about: "Cloudflare, Akamai, AWS WAF and other web application firewalls" },
  { id: "csp", name: "CSP", about: "Content Security Policy headers and script nonces" },
  { id: "filter", name: "Input filters & sanitisers", about: "HTML sanitisers, denylists, regex checks and character escaping" },
  { id: "ssrf", name: "SSRF protections", about: "IP allowlists, DNS checks, redirect blocks and metadata guards" },
  { id: "redirect", name: "Redirect validation", about: "Host checks on OAuth redirect_uri and post-login redirects" },
  { id: "2fa", name: "Two-factor authentication", about: "OTP, SMS, TOTP, WebAuthn and step-up checks" },
  { id: "rate", name: "Rate limits & lockouts", about: "Brute-force throttling, CAPTCHAs and request quotas" },
  { id: "csrf", name: "CSRF protections", about: "Anti-CSRF tokens, SameSite cookies and origin checks" },
  { id: "cors", name: "CORS policies", about: "Access-Control-Allow-Origin validation and credentialed requests" },
  { id: "access", name: "Access controls", about: "Role checks, tenant boundaries and authorization guards" },
  { id: "login", name: "Authentication", about: "Login flows, SSO, password reset and session guards" },
  { id: "verify", name: "Verification checks", about: "Email, domain, phone and account ownership verification" },
  { id: "upload", name: "File upload restrictions", about: "Extension allowlists, MIME checks and content validation" },
  { id: "path", name: "Path restrictions", about: "Directory traversal guards, normalization and chroot boundaries" },
  { id: "token", name: "Token & signature checks", about: "JWT verification, HMAC signatures and signed URLs" },
  { id: "sandbox", name: "Sandboxes & isolation", about: "Container, browser, parser and VM isolation boundaries" },
  { id: "fix", name: "Incomplete fixes", about: "Bypasses of earlier patches and fix regressions" },
  { id: "other", name: "Other protections", about: "Custom protections and mixed bypass techniques" },
];

export const defenceById = (id: string): DefenceMeta | undefined =>
  DEFENCES.find((d) => d.id === id);
