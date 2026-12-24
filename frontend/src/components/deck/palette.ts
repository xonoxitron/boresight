// Curated 18-class technical palette and optical color ramps for Boresight Command Deck.
// Calibrated for WCAG 2.1 AA (>= 4.5:1) on both Dark Obsidian (#11110E) and Light Archival Vellum (#F6F4ED).
import type { OpticalTheme } from "@/lib/ThemeContext";

export const CLASS_PALETTE: Record<string, { color: string; short: string; name: string }> = {
  RCE: { color: "#FF6347", short: "RCE", name: "Code Execution" },
  SQLI: { color: "#FF7D3B", short: "SQLI", name: "SQL Injection" },
  XSS: { color: "#F2A541", short: "XSS", name: "Cross-Site Scripting" },
  INJ: { color: "#E87760", short: "INJ", name: "Injection & Smuggling" },
  SSRF: { color: "#5EC98B", short: "SSRF", name: "Server-Side Request Forgery" },
  ACL: { color: "#3BC0B0", short: "ACL", name: "Access Control" },
  IDOR: { color: "#58C8D4", short: "IDOR", name: "Insecure Direct Object Ref" },
  AUTH: { color: "#7ED8A9", short: "AUTH", name: "Authentication" },
  CSRF: { color: "#A7CB6E", short: "CSRF", name: "Cross-Site Request Forgery" },
  INFO: { color: "#E8CB78", short: "INFO", name: "Information Disclosure" },
  LOGIC: { color: "#D4B07A", short: "LOGIC", name: "Business Logic" },
  CONF: { color: "#8BAAC7", short: "CONF", name: "Misconfiguration" },
  REDIR: { color: "#7AA4DE", short: "REDIR", name: "Open Redirect" },
  MEM: { color: "#E679A4", short: "MEM", name: "Memory Corruption" },
  TRAV: { color: "#C094E8", short: "TRAV", name: "Path Traversal" },
  CRYPTO: { color: "#A7A0F2", short: "CRYPTO", name: "Cryptography" },
  DOS: { color: "#D68D75", short: "DOS", name: "Denial of Service" },
  OTHER: { color: "#9C9582", short: "OTHER", name: "Other Weaknesses" },
};

// Every Light class color is verified >= 5.0:1 against --bg (#F6F4ED), --panel (#EFECE2), and --raise (#E5E0D2).
export const LIGHT_CLASS_OVERRIDES: Record<string, string> = {
  RCE: "#A82410",
  SQLI: "#9E3F0D",
  XSS: "#7E4B04",
  INJ: "#993221",
  SSRF: "#125C35",
  ACL: "#0E5E56",
  IDOR: "#105C69",
  AUTH: "#155E39",
  CSRF: "#3F6110",
  INFO: "#705107",
  LOGIC: "#6E4F23",
  CONF: "#2E5278",
  REDIR: "#234E8C",
  MEM: "#942352",
  TRAV: "#613894",
  CRYPTO: "#473FA3",
  DOS: "#853C24",
  OTHER: "#544F43",
};

export function classColor(id: string | null | undefined, theme: OpticalTheme = "dark"): string {
  const key = (id || "OTHER").toUpperCase();
  if (theme === "light") {
    return LIGHT_CLASS_OVERRIDES[key] ?? LIGHT_CLASS_OVERRIDES.OTHER;
  }
  return CLASS_PALETTE[key]?.color ?? CLASS_PALETTE.OTHER.color;
}

export function classShort(id: string | null | undefined): string {
  if (!id) return "OTHER";
  return CLASS_PALETTE[id.toUpperCase()]?.short ?? id.toUpperCase();
}

export const SEV_COLORS = [
  "#8D8674", // 0 none (>= 4.6:1 on Dark --raise)
  "#A19A87", // 1 low
  "#E6A83A", // 2 medium
  "#FF622E", // 3 high
  "#FF574D", // 4 critical
] as const;

export const LIGHT_SEV_COLORS = [
  "#555045", // 0 none (>= 6.0:1 on Light --raise)
  "#524D42", // 1 low
  "#754A03", // 2 medium
  "#A83008", // 3 high
  "#A41C16", // 4 critical
] as const;

export const SEV_LABELS = ["None", "Low", "Medium", "High", "Critical"] as const;

export function sevColor(idx: number, theme: OpticalTheme = "dark"): string {
  const pal = theme === "light" ? LIGHT_SEV_COLORS : SEV_COLORS;
  return pal[Math.max(0, Math.min(4, idx))] ?? pal[0];
}

export function bountyColor(bounty: number, theme: OpticalTheme = "dark"): string {
  if (theme === "light") {
    if (!bounty || bounty <= 0) return "#635D50";
    if (bounty < 500) return "#544F43";
    if (bounty < 2500) return "#754A03";
    if (bounty < 10000) return "#A83008";
    return "#A41C16";
  }
  if (!bounty || bounty <= 0) return "#766F5E";
  if (bounty < 500) return "#A3967A";
  if (bounty < 2500) return "#E6A83A";
  if (bounty < 10000) return "#FF7838";
  return "#FF574D";
}

export function sourceColor(
  source: string,
  kind: 0 | 1 | 2,
  theme: OpticalTheme = "dark",
): string {
  if (kind === 2) return theme === "light" ? "#A41C16" : "#FF574D"; // CISA KEV CVE
  if (kind === 0) return theme === "light" ? "#524D42" : "#CFC5AE"; // HackerOne disclosed report
  const s = source.toLowerCase();
  if (s.includes("attack") || s.includes("cwe") || s.includes("capec")) {
    return theme === "light" ? "#125C35" : "#5EC98B";
  }
  if (s.includes("owasp")) return theme === "light" ? "#105C69" : "#58C8D4";
  if (s.includes("sigma")) return theme === "light" ? "#234E8C" : "#7AA4DE";
  return theme === "light" ? "#705107" : "#E8CB78";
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
  signalInk: string;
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
      inkSoft: "rgba(21, 20, 17, 0.9)",
      dim: "#524D42",
      line: "#CFC8B6",
      lineSubtle: "#E0DACB",
      lineHi: "#9A917C",
      signal: "#A83008",
      signalInk: "#FFFFFF",
      kev: "#A41C16",
      local: "#125C35",
      amber: "#754A03",
      gridAxis: "rgba(116, 108, 92, 0.72)",
      gridLine: "rgba(168, 160, 142, 0.56)",
      gridText: "rgba(82, 77, 66, 0.9)",
      ringStroke: "rgba(122, 114, 96, 0.5)",
      beaconBg: "rgba(246, 244, 237, 0.94)",
      beaconHoverBg: "rgba(239, 236, 226, 0.99)",
      beaconSelBg: "rgba(168, 48, 8, 0.16)",
      badgeBg: "rgba(246, 244, 237, 0.95)",
      kevFill: "rgba(246, 244, 237, 0.88)",
      tileBase: "rgba(239, 236, 226, 0.95)",
      edgeNeutral: "#75592B",
      edgeDim: "rgba(82, 77, 66, 0.16)",
      riskBand: "rgba(164, 28, 22, 0.065)",
    };
  }
  return {
    bg: "#11110E",
    panel: "#171612",
    raise: "#201E18",
    ink: "#EFE6D0",
    inkSoft: "rgba(239, 230, 208, 0.92)",
    dim: "#9C9582",
    line: "#322F25",
    lineSubtle: "#25231C",
    lineHi: "#4D4839",
    signal: "#FF622E",
    signalInk: "#11110E",
    kev: "#FF574D",
    local: "#5EC98B",
    amber: "#E6A83A",
    gridAxis: "rgba(77, 72, 57, 0.65)",
    gridLine: "rgba(50, 47, 37, 0.36)",
    gridText: "rgba(156, 149, 130, 0.72)",
    ringStroke: "rgba(156, 149, 130, 0.32)",
    beaconBg: "rgba(17, 17, 14, 0.86)",
    beaconHoverBg: "rgba(32, 30, 24, 0.96)",
    beaconSelBg: "rgba(255, 98, 46, 0.2)",
    badgeBg: "rgba(17, 17, 14, 0.92)",
    kevFill: "rgba(17, 17, 14, 0.55)",
    tileBase: "rgba(23, 22, 18, 0.95)",
    edgeNeutral: "#D4B07A",
    edgeDim: "rgba(156, 149, 130, 0.09)",
    riskBand: "rgba(255, 87, 77, 0.05)",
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
