// Curated 18-class technical palette and optical color ramps for Boresight Command Deck.
// Calibrated for both Dark Obsidian (#11110E) and Light Archival Vellum (#F6F4ED).
import type { OpticalTheme } from "@/lib/ThemeContext";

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

const LIGHT_CLASS_OVERRIDES: Partial<Record<string, string>> = {
  RCE: "#D93A22",
  SQLI: "#D95D1E",
  XSS: "#C27813",
  INJ: "#BA4834",
  SSRF: "#1B7A4A",
  ACL: "#157E73",
  IDOR: "#187E8C",
  AUTH: "#278556",
  CSRF: "#5C8522",
  INFO: "#A47B14",
  LOGIC: "#8F6A34",
  CONF: "#436B94",
  REDIR: "#3464A6",
  MEM: "#B5386B",
  TRAV: "#7B4EB0",
  CRYPTO: "#5C54B8",
  DOS: "#9E533B",
  OTHER: "#666052",
};

export function classColor(id: string | null | undefined, theme: OpticalTheme = "dark"): string {
  const key = (id || "OTHER").toUpperCase();
  if (theme === "light") {
    return LIGHT_CLASS_OVERRIDES[key] ?? CLASS_PALETTE[key]?.color ?? "#666052";
  }
  return CLASS_PALETTE[key]?.color ?? CLASS_PALETTE.OTHER.color;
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

export const LIGHT_SEV_COLORS = [
  "#8A8373", // 0 none
  "#666052", // 1 low
  "#B5740A", // 2 medium
  "#D94616", // 3 high
  "#C62820", // 4 critical
] as const;

export const SEV_LABELS = ["None", "Low", "Medium", "High", "Critical"] as const;

export function sevColor(idx: number, theme: OpticalTheme = "dark"): string {
  const pal = theme === "light" ? LIGHT_SEV_COLORS : SEV_COLORS;
  return pal[Math.max(0, Math.min(4, idx))] ?? pal[0];
}

export function bountyColor(bounty: number, theme: OpticalTheme = "dark"): string {
  if (theme === "light") {
    if (!bounty || bounty <= 0) return "#A69E8E";
    if (bounty < 500) return "#786E58";
    if (bounty < 2500) return "#B5740A";
    if (bounty < 10000) return "#D94616";
    return "#C62820";
  }
  if (!bounty || bounty <= 0) return "#4A4539";
  if (bounty < 500) return "#8F8268";
  if (bounty < 2500) return "#E6A83A";
  if (bounty < 10000) return "#FF7838";
  return "#FF422E";
}

export function sourceColor(
  source: string,
  kind: 0 | 1 | 2,
  theme: OpticalTheme = "dark",
): string {
  if (kind === 2) return theme === "light" ? "#C62820" : "#FF3B30"; // CISA KEV CVE
  if (kind === 0) return theme === "light" ? "#5A5446" : "#CFC5AE"; // HackerOne disclosed report
  const s = source.toLowerCase();
  if (s.includes("attack") || s.includes("cwe") || s.includes("capec")) {
    return theme === "light" ? "#1B7A4A" : "#5EC98B";
  }
  if (s.includes("owasp")) return theme === "light" ? "#187E8C" : "#58C8D4";
  if (s.includes("sigma")) return theme === "light" ? "#3464A6" : "#7AA4DE";
  return theme === "light" ? "#A47B14" : "#E8CB78";
}

export type OpticalCanvasColors = {
  bg: string;
  panel: string;
  raise: string;
  ink: string;
  inkSoft: string;
  dim: string;
  line: string;
  lineSubtle: string;
  lineHi: string;
  signal: string;
  kev: string;
  local: string;
  amber: string;
  gridAxis: string;
  gridLine: string;
  gridText: string;
  ringStroke: string;
  beaconBg: string;
  beaconHoverBg: string;
  beaconSelBg: string;
  badgeBg: string;
  kevFill: string;
  tileBase: string;
  edgeNeutral: string;
  edgeDim: string;
  riskBand: string;
};

export function getOpticalCanvasColors(theme: OpticalTheme): OpticalCanvasColors {
  if (theme === "light") {
    return {
      bg: "#F6F4ED",
      panel: "#EFECE2",
      raise: "#E5E0D2",
      ink: "#151411",
      inkSoft: "rgba(21, 20, 17, 0.86)",
      dim: "#5E594C",
      line: "#D4CDBC",
      lineSubtle: "#E0DACB",
      lineHi: "#ABA28D",
      signal: "#D94616",
      kev: "#C62820",
      local: "#1B7A4A",
      amber: "#9E6809",
      gridAxis: "rgba(138, 130, 112, 0.65)",
      gridLine: "rgba(182, 175, 158, 0.55)",
      gridText: "rgba(94, 89, 76, 0.85)",
      ringStroke: "rgba(138, 130, 112, 0.45)",
      beaconBg: "rgba(246, 244, 237, 0.92)",
      beaconHoverBg: "rgba(239, 236, 226, 0.98)",
      beaconSelBg: "rgba(217, 70, 22, 0.16)",
      badgeBg: "rgba(246, 244, 237, 0.94)",
      kevFill: "rgba(246, 244, 237, 0.85)",
      tileBase: "rgba(239, 236, 226, 0.94)",
      edgeNeutral: "#8A6D3B",
      edgeDim: "rgba(94, 89, 76, 0.14)",
      riskBand: "rgba(198, 40, 32, 0.06)",
    };
  }
  return {
    bg: "#11110E",
    panel: "#171612",
    raise: "#201E18",
    ink: "#EFE6D0",
    inkSoft: "rgba(239, 230, 208, 0.9)",
    dim: "#918A77",
    line: "#322F25",
    lineSubtle: "#25231C",
    lineHi: "#4D4839",
    signal: "#FF622E",
    kev: "#FF3B30",
    local: "#5EC98B",
    amber: "#E6A83A",
    gridAxis: "rgba(77, 72, 57, 0.62)",
    gridLine: "rgba(50, 47, 37, 0.34)",
    gridText: "rgba(145, 138, 119, 0.62)",
    ringStroke: "rgba(145, 138, 119, 0.28)",
    beaconBg: "rgba(17, 17, 14, 0.84)",
    beaconHoverBg: "rgba(32, 30, 24, 0.96)",
    beaconSelBg: "rgba(255, 98, 46, 0.2)",
    badgeBg: "rgba(17, 17, 14, 0.9)",
    kevFill: "rgba(17, 17, 14, 0.55)",
    tileBase: "rgba(23, 22, 18, 0.95)",
    edgeNeutral: "#D4B07A",
    edgeDim: "rgba(145, 138, 119, 0.08)",
    riskBand: "rgba(255, 59, 48, 0.045)",
  };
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
