export const money = (n: number | null | undefined): string =>
  n && n > 0 ? "$" + Math.round(n).toLocaleString("en-US") : "";

export const num = (n: number | null | undefined): string =>
  typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "0";

export const plural = (n: number, w: string): string =>
  `${num(n)} ${w}${n === 1 ? "" : "s"}`;

export const clip = (t: string, n: number): string =>
  t.length > n ? t.slice(0, n - 1) + "…" : t;

export const pct = (ratio: number | null | undefined, digits = 1): string => {
  if (ratio == null || !Number.isFinite(ratio)) return "-";
  return `${(ratio * 100).toFixed(digits)}%`;
};

export const day = (d: string | null | undefined): string | null => {
  if (!d) return null;
  const parsed = new Date(d);
  if (Number.isNaN(parsed.getTime())) return d.slice(0, 10);
  return parsed.toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
  });
};

export const shortHash = (h: string | null | undefined, head = 6, tail = 4): string => {
  if (!h) return "-";
  if (h.length <= head + tail + 1) return h;
  return `${h.slice(0, head)}…${h.slice(-tail)}`;
};

export const programPath = (name: string): string =>
  `/program/${encodeURIComponent(name)}`;

export const classPath = (id: string): string =>
  `/class/${encodeURIComponent(id.toUpperCase())}`;
