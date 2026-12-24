import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { EMPTY_GRAPH, getGraph } from "@/lib/api";
import { useSystemHealth } from "@/lib/SystemContext";
import { useTheme } from "@/lib/ThemeContext";
import type { Graph } from "@/lib/types";
import BoresightMark from "./BoresightMark";
import type { FindPickTarget } from "./FindModal";
import s from "./Sheet.module.css";

const FindModal = lazy(() => import("./FindModal"));
const ShortcutsModal = lazy(() => import("./ShortcutsModal"));

export type NavSection =
  | "atlas"
  | "analyst"
  | "triage"
  | "enrich"
  | "workspace"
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
  ["enrich", "/enrich", "Enrich"],
  ["workspace", "/workspace", "Workspace"],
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
  const navigate = useNavigate();
  const { health, readonly } = useSystemHealth();
  const { theme, toggleTheme } = useTheme();
  const [findOpen, setFindOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);

  const isa = health?.asmie?.isa?.replace(/^x86_64-/, "").toUpperCase() || "AVX2-FMA";
  const asmieVer = health?.asmie?.version || "v0.4.0";
  const version = health?.version || "0.5.0";
  const embedderOnly = Boolean(health && health.asmie && !health.asmie.available);

  const openFind = useCallback(() => {
    setShortcutsOpen(false);
    setFindOpen(true);
    getGraph()
      .then((g) => setGraph(g))
      .catch(() => {});
  }, []);

  const handleFindPick = useCallback(
    (target: FindPickTarget) => {
      if (target.kind === "class") {
        navigate(`/?lens=polar&class=${encodeURIComponent(target.id)}`);
      } else if (target.kind === "weakness") {
        navigate(
          `/?lens=polar&class=${encodeURIComponent(target.classId)}&weakness=${encodeURIComponent(target.name)}`,
        );
      } else if (target.kind === "program") {
        navigate(`/program/${encodeURIComponent(target.name)}`);
      }
    },
    [navigate],
  );

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Global Cmd+K / Ctrl+K opens FindModal even when focused inside inputs
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openFind();
        return;
      }

      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if (e.key === "Escape") {
        if (shortcutsOpen) {
          e.preventDefault();
          setShortcutsOpen(false);
          return;
        }
        if (findOpen) {
          e.preventDefault();
          setFindOpen(false);
          return;
        }
        return;
      }

      if (inInput || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "/" || e.key === "f" || e.key === "F") {
        e.preventDefault();
        openFind();
      } else if (e.key === "?") {
        e.preventDefault();
        setFindOpen(false);
        setShortcutsOpen((v) => !v);
      } else if (e.key === "t" || e.key === "T") {
        e.preventDefault();
        toggleTheme();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [findOpen, shortcutsOpen, openFind, toggleTheme]);

  return (
    <div className={s.sheet}>
      <a href="#main-content" className="skipLink">
        Skip to main content
      </a>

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
          {readonly && (
            <span
              className={s.readonlyPill}
              title="Server started with --readonly: private note, session, and engagement writes are disabled."
            >
              READ-ONLY
            </span>
          )}
          <button
            type="button"
            className={s.iconBtn}
            onClick={openFind}
            title="Global Hybrid Search (Cmd+K, Ctrl+K, F, or /)"
          >
            Find <kbd aria-hidden="true">/</kbd>
          </button>
          <button
            type="button"
            className={s.iconBtn}
            onClick={toggleTheme}
            title={`Switch to ${theme === "dark" ? "Light Archival Vellum" : "Dark Obsidian"} theme (T)`}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          >
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button
            type="button"
            className={s.kbdHelp}
            onClick={() => setShortcutsOpen(true)}
            title="Keyboard Shortcuts (?)"
            aria-label="Keyboard Shortcuts"
          >
            ?
          </button>
          <Link
            to="/system"
            className={embedderOnly ? s.embedderPill : s.localPill}
            aria-current={here === "system" ? "page" : undefined}
            title={
              embedderOnly
                ? "Embedder-Only Mode: hybrid vector + FTS5 search active; local LLM GGUF optional"
                : "Bare-Metal ASMIE & Corpus Console"
            }
          >
            <span className={health ? (embedderOnly ? s.offlineDot : s.localDot) : s.offlineDot} />
            {embedderOnly ? "Embedder-Only" : health ? `LOCAL · ${isa}` : "SYSTEM"}
          </Link>
        </div>
      </header>

      <main id="main-content" tabIndex={-1} className={className}>
        {children}
      </main>

      <footer className={s.foot}>
        <span>Boresight v{version} · Every disclosed bug, zeroed to bare metal.</span>
        <span className={embedderOnly ? s.embedderFoot : s.attest}>
          <span className={health ? (embedderOnly ? s.offlineDot : s.localDot) : s.offlineDot} />
          {embedderOnly
            ? "Embedder-Only Mode (LLM GGUF optional) · 0 CLOUD"
            : `LOCAL · ASMIE ${asmieVer} · ${isa} · 0 CLOUD`}
          {readonly ? " · READ-ONLY" : ""}
        </span>
        <nav aria-label="Secondary links">
          <Link to="/">Atlas</Link>
          <Link to="/analyst">Workbench</Link>
          <Link to="/triage">Triage</Link>
          <Link to="/enrich">Enrich</Link>
          <Link to="/workspace">Workspace</Link>
          <Link to="/browse">Corpus</Link>
          <Link to="/system">System</Link>
        </nav>
      </footer>

      {findOpen && (
        <Suspense fallback={null}>
          <FindModal
            graph={graph}
            onPick={handleFindPick}
            onClose={() => setFindOpen(false)}
          />
        </Suspense>
      )}

      {shortcutsOpen && (
        <Suspense fallback={null}>
          <ShortcutsModal onClose={() => setShortcutsOpen(false)} />
        </Suspense>
      )}
    </div>
  );
}
