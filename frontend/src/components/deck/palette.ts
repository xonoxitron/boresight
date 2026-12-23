// Curated 18-class technical palette and optical color ramps for Boresight Command Deck.
// Tuned for crisp legibility on #11110E anodized obsidian with zero muddy washout.

export const CLASS_PALETTE: Record<string, { color: string; short: string; name: string }> = {
  RCE: { color: "#FF5238", short: "RCE", name: "Code Execution" },
  SQLI: { color: "#FF7D3B", short: "SQLI", name: "SQL Injection" },
  XSS: { color: "#F2A541", short: "XSS", name: "Cross-Site Scripting" },
  INJ: { color: "#E06D56", short: "INJ", name: "Injection & Smuggling" },
  SSRF: { color: "#5EC98B", short: "SSRF", name: "Server-Side Request Forgery" },
  ACL: { color: "#3BC0B0", short: "ACL", name: "Access Control" },
  IDOR: { color: "#58C8D4", short: "IDOR", name: "Insecure Direct Object Ref" },
  AUTH: { color: "#7ED8A9", short: "AUTH", name: "Authentication" },
  CSRF: { color: "#A7CB6E", short: "CSRF", name: "Cross-Site Request Forgery" },
  INFO: { color: "#E8CB78", short: "INFO", name: "Information Disclosure" },
  LOGIC: { color: "#D4B07A", short: "LOGIC", name: "Business Logic" },
  CONF: { color: "#8BAAC7", short: "CONF", name: "Misconfiguration" },
  REDIR: { color: "#7AA4DE", short: "REDIR", name: "Open Redirect" },
  MEM: { color: "#DE6E9A", short: "MEM", name: "Memory Corruption" },
  TRAV: { color: "#B88CE3", short: "TRAV", name: "Path Traversal" },
  CRYPTO: { color: "#9C94EB", short: "CRYPTO", name: "Cryptography" },
  DOS: { color: "#C9826B", short: "DOS", name: "Denial of Service" },
  OTHER: { color: "#918A77", short: "OTHER", name: "Other Weaknesses" },
};

export function classColor(id: string | null | undefined): string {
  if (!id) return CLASS_PALETTE.OTHER.color;
  return CLASS_PALETTE[id.toUpperCase()]?.color ?? CLASS_PALETTE.OTHER.color;
}

export function classShort(id: string | null | undefined): string {
  if (!id) return "OTHER";
  return CLASS_PALETTE[id.toUpperCase()]?.short ?? id.toUpperCase();
}

export const SEV_COLORS = [
  "#5C5649", // 0 none
  "#968F7D", // 1 low
  "#E6A83A", // 2 medium
  "#FF622E", // 3 high
  "#FF3B30", // 4 critical
] as const;

export const SEV_LABELS = ["None", "Low", "Medium", "High", "Critical"] as const;

export function sevColor(idx: number): string {
  return SEV_COLORS[Math.max(0, Math.min(4, idx))] ?? SEV_COLORS[0];
}

export function bountyColor(bounty: number): string {
  if (!bounty || bounty <= 0) return "#4A4539";
  if (bounty < 500) return "#8F8268";
  if (bounty < 2500) return "#E6A83A";
  if (bounty < 10000) return "#FF7838";
  return "#FF422E";
}

export function sourceColor(source: string, kind: 0 | 1 | 2): string {
  if (kind === 2) return "#FF3B30"; // CISA KEV CVE
  if (kind === 0) return "#CFC5AE"; // HackerOne disclosed report
  const s = source.toLowerCase();
  if (s.includes("attack") || s.includes("cwe") || s.includes("capec")) return "#5EC98B";
  if (s.includes("owasp")) return "#58C8D4";
  if (s.includes("sigma")) return "#7AA4DE";
  return "#E8CB78"; // Exploit-DB, HackTricks, PayloadsAllTheThings, GTFOBins, LOLBAS
}

export function compactMoney(n: number): string {
  if (!n || n <= 0) return "$0";
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `$${(n / 1_000).toFixed(1)}k`;
  if (n >= 1_000) return `$${(n / 1_000).toFixed(2)}k`;
  return `$${Math.round(n)}`;
}

export function clamp(v: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, v));
}

export function hexToRgba(hex: string, alpha: number): string {
  const h = hex.replace("#", "");
  if (h.length !== 6) return `rgba(239,230,208,${alpha})`;
  const r = parseInt(h.slice(0, 2), 16);
  const g = parseInt(h.slice(2, 4), 16);
  const b = parseInt(h.slice(4, 6), 16);
  return `rgba(${r},${g},${b},${alpha})`;
}
