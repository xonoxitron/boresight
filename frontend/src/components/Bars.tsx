import type { CSSProperties } from "react";
import { Link } from "react-router-dom";
import s from "@/styles/plain.module.css";

/** Counts drawn as fine machined tick-strips matching the radial atlas. */
export function Bars({
  rows,
}: {
  rows: { name: string; count: number; href?: string; onClick?: () => void }[];
}) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <ul className={s.bars}>
      {rows.map((r) => (
        <li key={r.name}>
          {r.href ? (
            <Link to={r.href}>{r.name}</Link>
          ) : r.onClick ? (
            <button onClick={r.onClick} style={{ textAlign: "left" }}>
              {r.name}
            </button>
          ) : (
            <span>{r.name}</span>
          )}
          <i
            style={{ "--v": Math.max(0.008, r.count / max) } as CSSProperties}
            aria-hidden="true"
          />
          <b>{r.count.toLocaleString("en-US")}</b>
        </li>
      ))}
    </ul>
  );
}

const LEVEL: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

/** Severity as four calibrated pips. */
export function Sev({ level }: { level: string | null | undefined }) {
  const k = LEVEL[(level || "").toLowerCase()] || 0;
  return (
    <span
      className={s.sev}
      data-k={k}
      role="img"
      aria-label={k ? `${level} severity` : "severity not set"}
      title={k ? `${level} severity` : "Severity not set"}
    >
      {[1, 2, 3, 4].map((i) => (
        <i key={i} data-on={i <= k ? "" : undefined} />
      ))}
    </span>
  );
}

/** Tick-strip ratio meter from 0 to 1. */
export function Meter({
  value,
  tone = "ink",
}: {
  value: number;
  tone?: "ink" | "hot" | "signal" | "amber" | "local";
}) {
  const clamped = Math.min(1, Math.max(0, Number.isFinite(value) ? value : 0));
  return (
    <i
      className={s.meter}
      data-hot={tone === "hot" ? "" : undefined}
      data-signal={tone === "signal" ? "" : undefined}
      data-amber={tone === "amber" ? "" : undefined}
      data-local={tone === "local" ? "" : undefined}
      style={{ "--v": clamped } as CSSProperties}
      aria-hidden="true"
    />
  );
}

export default Bars;
