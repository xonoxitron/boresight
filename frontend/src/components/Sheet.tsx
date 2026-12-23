import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import BoresightMark from "./BoresightMark";
import { useSystemHealth } from "@/lib/SystemContext";
import s from "./Sheet.module.css";

export type NavSection =
  | "atlas"
  | "analyst"
  | "triage"
  | "browse"
  | "bypasses"
  | "payloads"
  | "cves"
  | "system"
  | "";

const NAV: [NavSection, string, string][] = [
  ["atlas", "/", "Atlas"],
  ["analyst", "/analyst", "Analyst"],
  ["triage", "/triage", "Triage"],
  ["browse", "/browse", "Browse"],
  ["bypasses", "/bypasses", "Bypasses"],
  ["payloads", "/payloads", "Payloads"],
  ["cves", "/cves", "CVEs"],
];

// 120 tick marks round the ambient calibration dial: one every 3 deg, longer every 15 deg.
const TICKS = Array.from({ length: 120 }, (_, i) => {
  const a = (i * 3 * Math.PI) / 180;
  const r0 = i % 5 ? 371 : 364;
  const x = Math.cos(a);
  const y = Math.sin(a);
  return `M${(400 + x * r0).toFixed(1)} ${(400 + y * r0).toFixed(1)}L${(400 + x * 380).toFixed(1)} ${(400 + y * 380).toFixed(1)}`;
}).join("");

export default function Sheet({
  here = "",
  className = "",
  actions,
  children,
}: {
  here?: NavSection;
  className?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  const { health } = useSystemHealth();
  const isa = health?.asmie?.isa?.replace(/^x86_64-/, "").toUpperCase() || "AVX2-FMA";
  const asmieVer = health?.asmie?.version || "v0.4.0";

  return (
    <div className={s.sheet}>
      <svg className={s.dial} viewBox="0 0 800 800" aria-hidden="true" focusable="false">
        <g className={s.turn}>
          <path d={TICKS} />
        </g>
        <circle cx="400" cy="400" r="392" />
        <circle cx="400" cy="400" r="318" strokeDasharray="1 7" />
        <circle cx="400" cy="400" r="252" />
        <path d="M400 130V182M400 618V670M130 400H182M618 400H670M392 400H408M400 392V408" />
      </svg>

      {(["tl", "tr", "bl", "br"] as const).map((c) => (
        <i key={c} className={`${s.corner} ${s[c]}`} aria-hidden="true" />
      ))}

      <header className={s.top}>
        <nav className={s.nav} aria-label="Primary navigation">
          {NAV.map(([id, href, label]) => (
            <Link key={id} to={href} aria-current={id === here ? "page" : undefined}>
              {label}
            </Link>
          ))}
        </nav>

        <Link to="/" className={s.brand} aria-label="Boresight: Open Precision Command Deck">
          <BoresightMark size={22} />
          BORESIGHT
        </Link>

        <div className={s.right}>
          {actions && <span className={s.extra}>{actions}</span>}
          <Link
            to="/system"
            className={s.localPill}
            aria-current={here === "system" ? "page" : undefined}
            title="Bare-Metal ASMIE & Corpus Console"
          >
            <span className={health ? s.localDot : s.offlineDot} />
            {health ? `LOCAL · ${isa}` : "SYSTEM"}
          </Link>
        </div>
      </header>

      <main className={className}>{children}</main>

      <footer className={s.foot}>
        <span>Boresight v0.2.0 · Every disclosed bug, zeroed to bare metal.</span>
        <span className={s.attest}>
          <span className={health ? s.localDot : s.offlineDot} />
          LOCAL · ASMIE {asmieVer} · {isa} · 0 CLOUD
        </span>
        <nav aria-label="Secondary links">
          <Link to="/">Atlas</Link>
          <Link to="/analyst">Workbench</Link>
          <Link to="/triage">Triage</Link>
          <Link to="/browse">Corpus</Link>
          <Link to="/system">System</Link>
        </nav>
      </footer>
    </div>
  );
}
