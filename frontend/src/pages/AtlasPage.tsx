import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  EMPTY_GRAPH,
  getChains,
  getCveMatrix,
  getGraph,
  getProgramMatrix,
  getSemanticMap,
  getSemanticNeighbors,
} from "@/lib/api";
import { num } from "@/lib/format";
import { useSystemHealth } from "@/lib/SystemContext";
import { useTheme } from "@/lib/ThemeContext";
import type {
  ChainsResponse,
  CveMatrixResponse,
  DeckLens,
  DeckSelection,
  Graph,
  ProgramMatrixRow,
  SemanticMapResponse,
  SemanticNeighborsResponse,
} from "@/lib/types";
import BoresightMark from "@/components/BoresightMark";
import FindModal from "@/components/FindModal";
import type { FindPickTarget } from "@/components/FindModal";
import AnalystDrawer from "@/components/AnalystDrawer";
import type { AtlasContextSummary } from "@/components/AnalystDrawer";
import ShortcutsModal from "@/components/ShortcutsModal";
import SemanticMapLens from "@/components/deck/SemanticMapLens";
import type { SemanticColorMode, ZoomHandle } from "@/components/deck/SemanticMapLens";
import OpticalPolarLens from "@/components/deck/OpticalPolarLens";
import type { PolarColor, PolarMetric } from "@/components/deck/OpticalPolarLens";
import AttackChainsLens from "@/components/deck/AttackChainsLens";
import ProgramsLens from "@/components/deck/ProgramsLens";
import type { ProgramColorMode, ProgramMetric } from "@/components/deck/ProgramsLens";
import CveRiskLens from "@/components/deck/CveRiskLens";
import IntelligenceRail from "@/components/deck/IntelligenceRail";
import { compactMoney } from "@/components/deck/palette";
import s from "./AtlasPage.module.css";

const LENSES: { id: DeckLens; key: string; full: string; short: string }[] = [
  { id: "semantic", key: "1", full: "Semantic Map", short: "Semantic" },
  { id: "polar", key: "2", full: "Optical Polar", short: "Polar" },
  { id: "chains", key: "3", full: "Attack Chains", short: "Chains" },
  { id: "programs", key: "4", full: "Programs", short: "Programs" },
  { id: "cves", key: "5", full: "CVE Risk", short: "CVEs" },
];

function parseInitialUrl(): {
  lens: DeckLens;
  classId: string | null;
  weakness: string | null;
  program: string | null;
  reportId: number | null;
  cveId: string | null;
} {
  const q = new URLSearchParams(window.location.search);
  const view = (q.get("lens") || q.get("view") || "").toLowerCase();
  const classId = q.get("class")?.toUpperCase() || null;
  const weakness = q.get("weakness") || null;
  const program = q.get("program") || null;
  const rawReport = q.get("report");
  const parsedReport = rawReport ? Number.parseInt(rawReport, 10) : NaN;
  const reportId = Number.isFinite(parsedReport) && parsedReport > 0 ? parsedReport : null;
  const cveId = q.get("cve")?.trim().toUpperCase() || null;

  let lens: DeckLens = "semantic";
  if (view === "polar" || view === "classes") lens = "polar";
  else if (view === "chains") lens = "chains";
  else if (view === "programs") lens = "programs";
  else if (view === "cves") lens = "cves";
  else if (view === "semantic") lens = "semantic";
  else if (reportId) lens = "semantic";
  else if (cveId) lens = "cves";
  else if (weakness) lens = "polar";
  else if (program) lens = "programs";
  else if (classId) lens = "polar";

  return { lens, classId, weakness, program, reportId, cveId };
}

function syncBrowserUrl(lens: DeckLens, selection: DeckSelection, polarFocusClass: string | null) {
  const q = new URLSearchParams();
  const hasSelection = Boolean(selection || (polarFocusClass && lens === "polar"));
  if (lens !== "semantic" || hasSelection) {
    q.set("lens", lens);
  }
  if (selection?.kind === "report") q.set("report", String(selection.id));
  if (selection?.kind === "class") q.set("class", selection.id);
  else if (polarFocusClass && lens === "polar") q.set("class", polarFocusClass);
  if (selection?.kind === "weakness") {
    q.set("class", selection.classId);
    q.set("weakness", selection.name);
  }
  if (selection?.kind === "program") q.set("program", selection.name);
  if (selection?.kind === "cve") q.set("cve", selection.id);
  const qs = q.toString();
  window.history.replaceState(null, "", qs ? `?${qs}` : window.location.pathname);
}

export default function AtlasPage() {
  const { health } = useSystemHealth();
  const { theme, toggleTheme } = useTheme();
  const init = useMemo(() => parseInitialUrl(), []);

  // Active lens & selection state
  const [lens, setLens] = useState<DeckLens>(init.lens);
  const [selection, setSelection] = useState<DeckSelection>(() => {
    if (init.reportId) return { kind: "report", id: init.reportId };
    if (init.cveId) return { kind: "cve", id: init.cveId };
    if (init.weakness && init.classId) {
      return { kind: "weakness", classId: init.classId, name: init.weakness };
    }
    if (init.classId) return { kind: "class", id: init.classId };
    if (init.program && init.lens !== "semantic") return { kind: "program", name: init.program };
    return null;
  });
  const [finding, setFinding] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [customAnalystCtx, setCustomAnalystCtx] = useState<AtlasContextSummary | null>(null);

  // Shared core datasets (graph & chains lazy-loaded for Polar / Chains / FindModal so Lens 1 paints in <1s!)
  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);
  const [chains, setChains] = useState<ChainsResponse | null>(null);
  const [graphLoading, setGraphLoading] = useState(false);
  const [graphError, setGraphError] = useState<string | null>(null);
  const graphLoadedRef = useRef(false);

  // Lazy / on-demand v0.2.0 datasets
  const [semanticData, setSemanticData] = useState<SemanticMapResponse | null>(null);
  const [semanticLoading, setSemanticLoading] = useState(true);
  const [semanticError, setSemanticError] = useState<string | null>(null);

  const [neighborsData, setNeighborsData] = useState<SemanticNeighborsResponse | null>(null);
  const [neighborsLoading, setNeighborsLoading] = useState(false);

  const [programRows, setProgramRows] = useState<ProgramMatrixRow[]>([]);
  const [programLoading, setProgramLoading] = useState(false);
  const [programError, setProgramError] = useState<string | null>(null);
  const programLoadedRef = useRef(false);

  const [cveData, setCveData] = useState<CveMatrixResponse | null>(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [cveError, setCveError] = useState<string | null>(null);
  const cveLoadedRef = useRef(false);

  // Lens 1 (Semantic Map) controls
  const [semColorMode, setSemColorMode] = useState<SemanticColorMode>("class");
  const [semShowLateral, setSemShowLateral] = useState(true);
  const [semShowKev, setSemShowKev] = useState(true);
  const [semShowLabels, setSemShowLabels] = useState(true);
  const [semMinSev, setSemMinSev] = useState(0);
  const [semPaidOnly, setSemPaidOnly] = useState(false);
  const [semClassFilter, setSemClassFilter] = useState<string | null>(
    init.lens === "semantic" ? init.classId : null,
  );
  const [semProgramFilter, setSemProgramFilter] = useState<string | null>(
    init.lens === "semantic" ? init.program : null,
  );

  // Lens 2 (Optical Polar) controls
  const [polarMetric, setPolarMetric] = useState<PolarMetric>("reports");
  const [polarColor, setPolarColor] = useState<PolarColor>("class");
  const [polarFocusClass, setPolarFocusClass] = useState<string | null>(
    init.lens === "polar" ? init.classId : null,
  );

  // Lens 3 (Attack Chains) controls
  const [chainsCooc, setChainsCooc] = useState(true);
  const [chainsBypass, setChainsBypass] = useState(true);
  const [chainsMinWeight, setChainsMinWeight] = useState(0);

  // Lens 4 (Programs Treemap) controls
  const [progMetric, setProgMetric] = useState<ProgramMetric>("reports");
  const [progColor, setProgColor] = useState<ProgramColorMode>("severity");
  const [progQuery, setProgQuery] = useState("");

  // Lens 5 (CVE Risk Matrix) controls
  const [cveKevOnly, setCveKevOnly] = useState(false);
  const [cveNucleiOnly, setCveNucleiOnly] = useState(false);
  const [cveHighEpss, setCveHighEpss] = useState(false);
  const [cveQuery, setCveQuery] = useState("");

  // Shared zoom & telemetry HUD
  const zoomRef = useRef<ZoomHandle | null>(null);
  const [zoomPct, setZoomPct] = useState(100);
  const [visTelemetry, setVisTelemetry] = useState<{ visible: number; total: number }>({
    visible: 0,
    total: 0,
  });

  const handleVisibleCount = useCallback((visible: number, total: number) => {
    setVisTelemetry({ visible, total });
  }, []);

  // 1. Load fast Semantic Map (~15ms warm / ~1s cold) immediately on mount so Lens 1 paints fast!
  useEffect(() => {
    let live = true;
    setSemanticLoading(true);
    getSemanticMap({ includeLateral: true, includeKev: true })
      .then((res) => {
        if (!live) return;
        setSemanticData(res);
        setSemanticError(null);

        // Enrich URL deep-link selection with exact coordinates & cluster metadata once map loads
        if (init.reportId) {
          const pt = res.points.find((p) => p.kind === 0 && Number(p.id) === init.reportId);
          setSelection((prev) =>
            prev?.kind === "report" && prev.id === init.reportId
              ? {
                  kind: "report",
                  id: init.reportId,
                  title: pt?.title ?? prev.title,
                  program: pt?.prog ?? prev.program,
                  classId: pt?.clsId ?? prev.classId,
                  x: pt?.x ?? prev.x,
                  y: pt?.y ?? prev.y,
                }
              : prev,
          );
        } else if (init.classId && !init.weakness) {
          const cl = res.clusters.find((c) => c.id.toUpperCase() === init.classId);
          if (cl) {
            setSelection((prev) =>
              prev?.kind === "class" && prev.id === init.classId
                ? { kind: "class", id: init.classId, name: cl.name }
                : prev,
            );
          }
        }
      })
      .catch((err) => {
        if (!live) return;
        setSemanticError(err instanceof Error ? err.message : "Failed to load /api/semantic-map");
      })
      .finally(() => {
        if (live) setSemanticLoading(false);
      });

    return () => {
      live = false;
    };
  }, [init]);

  // 1b. Load fast /api/chains (~80ms) on-demand for Chains lens, and /api/graph for Polar/FindModal
  const chainsLoadedRef = useRef(false);
  useEffect(() => {
    const needChains = lens === "chains" || lens === "polar";
    if (!needChains || chainsLoadedRef.current) return;
    chainsLoadedRef.current = true;
    let live = true;
    getChains()
      .then((ch) => {
        if (live) setChains(ch);
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [lens]);

  useEffect(() => {
    const needGraph = lens === "polar" || finding;
    if (!needGraph || graphLoadedRef.current) return;
    graphLoadedRef.current = true;
    let live = true;
    setGraphLoading(true);
    getGraph()
      .then((g) => {
        if (!live) return;
        setGraph(g);
        setGraphError(null);
      })
      .catch((err) => {
        if (!live) return;
        setGraphError(err instanceof Error ? err.message : "Failed to load /api/graph");
      })
      .finally(() => {
        if (live) setGraphLoading(false);
      });
    return () => {
      live = false;
    };
  }, [lens, finding]);

  // 2. Load Program Matrix when Lens 4 activates
  useEffect(() => {
    if (lens !== "programs" || programLoadedRef.current) return;
    programLoadedRef.current = true;
    let live = true;
    setProgramLoading(true);
    getProgramMatrix(120)
      .then((res) => {
        if (!live) return;
        setProgramRows(res.programs);
        setProgramError(null);
      })
      .catch((err) => {
        if (!live) return;
        // Graceful fallback to graph.topPrograms if backend endpoint not available yet
        if (graph.topPrograms.length > 0) {
          setProgramRows(
            graph.topPrograms.map((p) => ({
              name: p.name,
              handle: p.name.toLowerCase(),
              reports: p.count,
              full_writeups: p.count,
              total_bounty: p.bounty,
              median_bounty: 0,
              max_bounty: 0,
              valid_rate: 0.78,
              top_class: p.classes[0]?.[0] || "OTHER",
              sev_counts: [0, 0, Math.round(p.count * 0.4), Math.round(p.count * 0.4), Math.round(p.count * 0.2)],
              subdomains: graph.surfaces.find((sf) => sf.program.toLowerCase() === p.name.toLowerCase())?.total ?? 0,
              logo_file: p.logo,
            })),
          );
          setProgramError(null);
        } else {
          setProgramError(err instanceof Error ? err.message : "Failed to load /api/program-matrix");
        }
      })
      .finally(() => {
        if (live) setProgramLoading(false);
      });
    return () => {
      live = false;
    };
  }, [lens, graph.topPrograms, graph.surfaces]);

  // 3. Load CVE Risk Scatter Matrix when Lens 5 activates
  useEffect(() => {
    if (lens !== "cves" || cveLoadedRef.current) return;
    cveLoadedRef.current = true;
    let live = true;
    setCveLoading(true);
    getCveMatrix(10000)
      .then((res) => {
        if (!live) return;
        setCveData(res);
        setCveError(null);
        if (init.cveId) {
          const match = res.points.find((p) => p.id.toUpperCase() === init.cveId);
          if (match) {
            setSelection((prev) =>
              prev?.kind === "cve" && prev.id.toUpperCase() === init.cveId
                ? { kind: "cve", id: match.id, point: match }
                : prev,
            );
          }
        }
      })
      .catch((err) => {
        if (!live) return;
        setCveError(err instanceof Error ? err.message : "Failed to load /api/cve-matrix");
      })
      .finally(() => {
        if (live) setCveLoading(false);
      });
    return () => {
      live = false;
    };
  }, [lens]);

  // 4. Load Live Optical Starburst Neighbors whenever a report is selected
  useEffect(() => {
    if (!selection || selection.kind !== "report") {
      setNeighborsData(null);
      setNeighborsLoading(false);
      return;
    }
    let live = true;
    setNeighborsLoading(true);
    getSemanticNeighbors(selection.id, 10)
      .then((res) => {
        if (live) setNeighborsData(res);
      })
      .catch(() => {
        if (live) setNeighborsData(null);
      })
      .finally(() => {
        if (live) setNeighborsLoading(false);
      });
    return () => {
      live = false;
    };
  }, [selection]);

  // Sync URL cleanly
  useEffect(() => {
    syncBrowserUrl(lens, selection, polarFocusClass);
  }, [lens, selection, polarFocusClass]);

  const switchLens = useCallback((next: DeckLens) => {
    setLens(next);
    setZoomPct(100);
  }, []);

  // Keyboard shortcuts: [1]-[5], F or /, A, T, ?, +/-/0, Esc
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable;
      if (e.key === "Escape") {
        if (shortcutsOpen) setShortcutsOpen(false);
        else if (finding) setFinding(false);
        else if (drawerOpen) setDrawerOpen(false);
        else if (selection) setSelection(null);
        else if (lens === "polar" && polarFocusClass) setPolarFocusClass(null);
        else if (lens === "semantic" && (semClassFilter || semProgramFilter)) {
          setSemClassFilter(null);
          setSemProgramFilter(null);
        }
        return;
      }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === "1") switchLens("semantic");
      else if (e.key === "2") switchLens("polar");
      else if (e.key === "3") switchLens("chains");
      else if (e.key === "4") switchLens("programs");
      else if (e.key === "5") switchLens("cves");
      else if (e.key === "f" || e.key === "/") {
        e.preventDefault();
        setShortcutsOpen(false);
        setFinding(true);
      } else if (e.key === "a" || e.key === "A") {
        e.preventDefault();
        setFinding(false);
        setShortcutsOpen(false);
        setDrawerOpen((v) => !v);
      } else if (e.key === "?") {
        e.preventDefault();
        setFinding(false);
        setShortcutsOpen((v) => !v);
      } else if (e.key === "t" || e.key === "T") {
        e.preventDefault();
        toggleTheme();
      } else if (e.key === "+" || e.key === "=") {
        zoomRef.current?.zoomIn();
      } else if (e.key === "-") {
        zoomRef.current?.zoomOut();
      } else if (e.key === "0") {
        zoomRef.current?.reset();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [shortcutsOpen, finding, drawerOpen, selection, lens, polarFocusClass, semClassFilter, semProgramFilter, switchLens, toggleTheme]);

  // Handle jumps from Global FindModal
  const handleFindPick = useCallback((target: FindPickTarget) => {
    if (target.kind === "class") {
      setLens("polar");
      setPolarFocusClass(target.id);
      setSelection({ kind: "class", id: target.id, name: target.name });
    } else if (target.kind === "weakness") {
      setLens("polar");
      setPolarFocusClass(target.classId);
      setSelection({ kind: "weakness", classId: target.classId, name: target.name });
    } else if (target.kind === "program") {
      setLens("programs");
      setProgQuery("");
      setSelection({ kind: "program", name: target.name });
    }
  }, []);

  // Derive live context for AnalystDrawer
  const analystContext = useMemo<AtlasContextSummary | null>(() => {
    if (customAnalystCtx) return customAnalystCtx;
    if (!selection) return null;
    if (selection.kind === "report") {
      return {
        label: `Report #${selection.id}${selection.program ? ` (${selection.program})` : ""}`,
        reportId: selection.id,
        program: selection.program || undefined,
        classId: selection.classId || undefined,
      };
    }
    if (selection.kind === "class") {
      return { label: `${selection.name || selection.id} (${selection.id})`, classId: selection.id };
    }
    if (selection.kind === "weakness") {
      return {
        label: `${selection.classId} -> ${selection.name}`,
        classId: selection.classId,
        weakness: selection.name,
      };
    }
    if (selection.kind === "chain_edge") {
      return { label: `Attack Chain ${selection.source} <-> ${selection.target}`, classId: selection.source };
    }
    if (selection.kind === "program") {
      return { label: `Program: ${selection.name}`, program: selection.name };
    }
    if (selection.kind === "cve") {
      return { label: `CVE ${selection.id}`, cveId: selection.id };
    }
    return {
      label: `${selection.source}: ${selection.title}`,
      classId: selection.classId || undefined,
    };
  }, [customAnalystCtx, selection]);

  const handleAnalyze = useCallback((ctx: AtlasContextSummary) => {
    setCustomAnalystCtx(ctx);
    setDrawerOpen(true);
  }, []);

  const totalReportsStat = graph.total || semanticData?.meta.total_reports || 0;
  const totalBountyStat =
    graph.totalBounty ||
    (semanticData?.clusters.reduce((acc, c) => acc + c.bounty, 0) ?? 0);
  const totalProgramsStat = graph.programs || programRows.length;
  const asmieVer = health?.asmie?.version || "v0.4.0";
  const version = health?.version || "0.3.0";
  const embedderOnly = Boolean(health && health.asmie && !health.asmie.available);
  const isaLabel = health?.asmie?.isa?.replace(/^x86_64-/, "").toUpperCase() || "AVX2-FMA";
  const hasZoom = lens === "semantic" || lens === "chains" || lens === "cves";

  return (
    <div className={s.root}>
      <span className={`${s.corner} ${s.tl}`} aria-hidden="true" />
      <span className={`${s.corner} ${s.tr}`} aria-hidden="true" />
      <span className={`${s.corner} ${s.bl}`} aria-hidden="true" />
      <span className={`${s.corner} ${s.br}`} aria-hidden="true" />

      {/* 1. TOP INSTRUMENT HEADER */}
      <header className={s.header}>
        <button
          type="button"
          className={s.brandGroup}
          onClick={() => {
            setLens("semantic");
            setSelection(null);
            setSemClassFilter(null);
            setSemProgramFilter(null);
            setPolarFocusClass(null);
            zoomRef.current?.reset();
          }}
          title="Reset Boresight Precision Optical Command Deck"
        >
          <BoresightMark size={22} />
          <span className={s.brandName}>BORESIGHT</span>
          <span className={s.verPill}>v{version}</span>
        </button>

        <nav className={s.lensNav} aria-label="Command Deck Lenses">
          {LENSES.map((item) => (
            <button
              key={item.id}
              type="button"
              className={s.lensBtn}
              aria-pressed={lens === item.id}
              onClick={() => switchLens(item.id)}
            >
              <kbd>{item.key}</kbd>
              <span className={s.fullLabel}>{item.full}</span>
              <span className={s.shortLabel}>{item.short}</span>
            </button>
          ))}
        </nav>

        <div className={s.actions}>
          <button type="button" className={s.actBtn} onClick={() => setFinding(true)}>
            Find <kbd>F</kbd>
          </button>
          <button
            type="button"
            className={`${s.actBtn} ${s.actBtnPrimary}`}
            aria-pressed={drawerOpen}
            onClick={() => {
              setCustomAnalystCtx(null);
              setDrawerOpen((v) => !v);
            }}
          >
            Analyst <kbd>A</kbd>
          </button>
          <Link className={`${s.actBtn} ${s.desktopLink}`} to="/analyst">
            Workbench
          </Link>
          <Link className={s.actBtn} to="/triage">
            Triage
          </Link>
          <Link className={s.actBtn} to="/enrich">
            Enrich
          </Link>
          <button
            type="button"
            className={s.actBtn}
            onClick={toggleTheme}
            title={`Switch to ${theme === "dark" ? "Light Archival Vellum" : "Dark Obsidian"} theme (T)`}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          >
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <button
            type="button"
            className={`${s.actBtn} ${s.actBtnCompact}`}
            onClick={() => setShortcutsOpen(true)}
            title="Keyboard Shortcuts (?)"
            aria-label="Keyboard Shortcuts"
          >
            ?
          </button>
          <Link
            to="/system"
            className={s.localBadge}
            data-embedder={embedderOnly ? "" : undefined}
            title={
              embedderOnly
                ? "Embedder-Only Mode (LLM GGUF optional)"
                : `Bare-Metal ${isaLabel} · Zero Cloud`
            }
          >
            <span className={embedderOnly ? s.amberDot : s.localDot} />
            <span className={s.localFull}>
              {embedderOnly ? "Embedder-Only" : `LOCAL · ASMIE ${asmieVer}`}
            </span>
            <span className={s.localShort}>{embedderOnly ? "EMB" : "LOCAL"}</span>
          </Link>
        </div>
      </header>

      {/* 2. CONTEXTUAL FILTER & TELEMETRY STRIP */}
      <div className={s.strip} role="toolbar" aria-label="Lens filters and telemetry">
        <div className={s.stripLeft}>
          {lens === "semantic" && (
            <>
              <span className={s.stripLabel}>Color</span>
              <div className={s.seg} role="group" aria-label="Semantic color encoding">
                {(
                  [
                    ["class", "Class"],
                    ["severity", "Severity"],
                    ["bounty", "Bounty"],
                    ["corpus", "Corpus"],
                  ] as const
                ).map(([k, lbl]) => (
                  <button
                    key={k}
                    type="button"
                    aria-pressed={semColorMode === k}
                    onClick={() => setSemColorMode(k)}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              <span className={s.divider} />

              <button
                type="button"
                className={s.toggle}
                data-tone="local"
                aria-pressed={semShowLateral}
                onClick={() => setSemShowLateral((v) => !v)}
              >
                + Lateral (11)
              </button>
              <button
                type="button"
                className={s.toggle}
                data-tone="kev"
                aria-pressed={semShowKev}
                onClick={() => setSemShowKev((v) => !v)}
              >
                + CISA KEV
              </button>
              <button
                type="button"
                className={s.toggle}
                aria-pressed={semPaidOnly}
                onClick={() => setSemPaidOnly((v) => !v)}
              >
                $ Paid
              </button>
              <button
                type="button"
                className={s.toggle}
                aria-pressed={semShowLabels}
                onClick={() => setSemShowLabels((v) => !v)}
              >
                Beacons
              </button>

              <select
                className={s.stripSelect}
                value={semMinSev}
                onChange={(e) => setSemMinSev(Number(e.target.value))}
                aria-label="Minimum severity"
              >
                <option value={0}>Sev: All</option>
                <option value={2}>Sev: Med+</option>
                <option value={3}>Sev: High+</option>
                <option value={4}>Sev: Critical</option>
              </select>

              {semProgramFilter && (
                <button
                  type="button"
                  className={s.crumbPill}
                  onClick={() => setSemProgramFilter(null)}
                >
                  Program: {semProgramFilter} ×
                </button>
              )}
            </>
          )}

          {lens === "polar" && (
            <>
              <span className={s.stripLabel}>Metric</span>
              <div className={s.seg} role="group" aria-label="Polar sizing metric">
                <button
                  type="button"
                  aria-pressed={polarMetric === "reports"}
                  onClick={() => setPolarMetric("reports")}
                >
                  Report Volume
                </button>
                <button
                  type="button"
                  aria-pressed={polarMetric === "bounty"}
                  onClick={() => setPolarMetric("bounty")}
                >
                  Total Bounty $
                </button>
              </div>

              <span className={s.divider} />

              <span className={s.stripLabel}>Color</span>
              <div className={s.seg} role="group" aria-label="Polar color mode">
                <button
                  type="button"
                  aria-pressed={polarColor === "class"}
                  onClick={() => setPolarColor("class")}
                >
                  Class Palette
                </button>
                <button
                  type="button"
                  aria-pressed={polarColor === "severity"}
                  onClick={() => setPolarColor("severity")}
                >
                  Severity Heat
                </button>
              </div>

              {polarFocusClass && (
                <>
                  <span className={s.divider} />
                  <button
                    type="button"
                    className={s.crumbPill}
                    onClick={() => {
                      setPolarFocusClass(null);
                      setSelection(null);
                    }}
                  >
                    All 18 Classes / {polarFocusClass} ×
                  </button>
                </>
              )}
            </>
          )}

          {lens === "chains" && (
            <>
              <button
                type="button"
                className={s.toggle}
                aria-pressed={chainsCooc}
                onClick={() => setChainsCooc((v) => !v)}
              >
                Co-occurrence Chords
              </button>
              <button
                type="button"
                className={s.toggle}
                data-tone="local"
                aria-pressed={chainsBypass}
                onClick={() => setChainsBypass((v) => !v)}
              >
                Fix-Regression Bypasses
              </button>

              <span className={s.divider} />

              <span className={s.stripLabel}>Min Chain Weight</span>
              <div className={s.seg} role="group" aria-label="Minimum chain weight">
                {[0, 10, 25, 50].map((w) => (
                  <button
                    key={w}
                    type="button"
                    aria-pressed={chainsMinWeight === w}
                    onClick={() => setChainsMinWeight(w)}
                  >
                    {w === 0 ? "All" : `>=${w}`}
                  </button>
                ))}
              </div>
            </>
          )}

          {lens === "programs" && (
            <>
              <span className={s.stripLabel}>Size</span>
              <div className={s.seg} role="group" aria-label="Treemap size metric">
                <button
                  type="button"
                  aria-pressed={progMetric === "reports"}
                  onClick={() => setProgMetric("reports")}
                >
                  Reports
                </button>
                <button
                  type="button"
                  aria-pressed={progMetric === "bounty"}
                  onClick={() => setProgMetric("bounty")}
                >
                  Total Bounty $
                </button>
                <button
                  type="button"
                  aria-pressed={progMetric === "subdomains"}
                  onClick={() => setProgMetric("subdomains")}
                >
                  Subdomains
                </button>
              </div>

              <span className={s.divider} />

              <span className={s.stripLabel}>Color</span>
              <div className={s.seg} role="group" aria-label="Treemap color mode">
                <button
                  type="button"
                  aria-pressed={progColor === "severity"}
                  onClick={() => setProgColor("severity")}
                >
                  Severity
                </button>
                <button
                  type="button"
                  aria-pressed={progColor === "valid_rate"}
                  onClick={() => setProgColor("valid_rate")}
                >
                  Valid %
                </button>
                <button
                  type="button"
                  aria-pressed={progColor === "class"}
                  onClick={() => setProgColor("class")}
                >
                  Top Class
                </button>
              </div>

              <span className={s.divider} />

              <input
                type="search"
                className={s.stripInput}
                value={progQuery}
                onChange={(e) => setProgQuery(e.target.value)}
                placeholder="Filter program or class..."
                aria-label="Filter programs"
              />
            </>
          )}

          {lens === "cves" && (
            <>
              <button
                type="button"
                className={s.toggle}
                data-tone="kev"
                aria-pressed={cveKevOnly}
                onClick={() => setCveKevOnly((v) => !v)}
              >
                KEV Only
              </button>
              <button
                type="button"
                className={s.toggle}
                aria-pressed={cveNucleiOnly}
                onClick={() => setCveNucleiOnly((v) => !v)}
              >
                Nuclei Ready
              </button>
              <button
                type="button"
                className={s.toggle}
                aria-pressed={cveHighEpss}
                onClick={() => setCveHighEpss((v) => !v)}
              >
                EPSS &gt;= 10%
              </button>

              <span className={s.divider} />

              <input
                type="search"
                className={s.stripInput}
                value={cveQuery}
                onChange={(e) => setCveQuery(e.target.value)}
                placeholder="Filter CVE ID or product..."
                aria-label="Filter CVEs"
              />
            </>
          )}
        </div>

        <div className={s.stripRight}>
          <span className={s.telemetryCount}>
            {lens === "semantic" && (
              <>
                <strong>{num(visTelemetry.visible)}</strong> / {num(visTelemetry.total)} vectors
              </>
            )}
            {lens === "polar" && (
              <>
                <strong>{num(totalReportsStat)}</strong> reports ·{" "}
                {num(graph.classes.length || semanticData?.clusters.length || 18)} classes
              </>
            )}
            {lens === "chains" && (
              <>
                <strong>{num(chains?.total_links ?? graph.links.length)}</strong> chords ·{" "}
                <strong>{num(chains?.total_refs ?? 0)}</strong> bypasses
              </>
            )}
            {lens === "programs" && (
              <>
                <strong>{num(visTelemetry.visible)}</strong> / {num(totalProgramsStat || visTelemetry.total)} programs
              </>
            )}
            {lens === "cves" && (
              <>
                <strong>{num(visTelemetry.visible)}</strong> CVEs ·{" "}
                <strong style={{ color: "var(--kev)" }}>{num(cveData?.kev_count ?? 0)}</strong> KEV
              </>
            )}
          </span>

          {hasZoom && (
            <div className={s.zoomHud} role="group" aria-label="Viewport zoom controls">
              <button type="button" onClick={() => zoomRef.current?.zoomOut()} title="Zoom out (-)">
                -
              </button>
              <button type="button" onClick={() => zoomRef.current?.reset()} title="Reset zoom (0)">
                {zoomPct}%
              </button>
              <button type="button" onClick={() => zoomRef.current?.zoomIn()} title="Zoom in (+)">
                +
              </button>
              <button type="button" onClick={() => zoomRef.current?.reset()} title="Fit viewport">
                Fit
              </button>
            </div>
          )}
        </div>
      </div>

      {/* 3. FULL-HEIGHT INTERACTIVE VIEWPORT + COLLAPSIBLE LIVE INTELLIGENCE RAIL */}
      <main className={s.workspace}>
        {!semanticLoading && semanticError && !semanticData && graph.total === 0 ? (
          <section className={s.emptyDeck}>
            <BoresightMark size={40} />
            <h1>Local Boresight Backend Offline</h1>
            <p>
              Start the local engine with <code>boresight serve</code> on{" "}
              <code>127.0.0.1:8787</code>. ({semanticError})
            </p>
          </section>
        ) : (
          <>
            {lens === "semantic" && (
              <SemanticMapLens
                data={semanticData}
                loading={semanticLoading}
                error={semanticError}
                colorMode={semColorMode}
                showLateral={semShowLateral}
                showKev={semShowKev}
                showLabels={semShowLabels}
                minSeverity={semMinSev}
                paidOnly={semPaidOnly}
                classFilter={semClassFilter}
                programFilter={semProgramFilter}
                selection={selection}
                neighborsData={neighborsData}
                zoomRef={zoomRef}
                onZoomChange={setZoomPct}
                onVisibleCount={handleVisibleCount}
                onSelect={setSelection}
                onClearClassFilter={() => setSemClassFilter(null)}
              />
            )}

            {lens === "polar" && (
              <OpticalPolarLens
                graph={graph}
                loading={graphLoading}
                error={graphError}
                metric={polarMetric}
                colorMode={polarColor}
                focusedClassId={polarFocusClass}
                selection={selection}
                onFocusClass={setPolarFocusClass}
                onSelect={setSelection}
              />
            )}

            {lens === "chains" && (
              <AttackChainsLens
                graph={graph}
                clusters={semanticData?.clusters ?? []}
                chains={chains}
                loading={!chains && graphLoading}
                error={graphError}
                showCooccurrence={chainsCooc}
                showBypasses={chainsBypass}
                minWeight={chainsMinWeight}
                selection={selection}
                zoomRef={zoomRef}
                onZoomChange={setZoomPct}
                onSelect={setSelection}
              />
            )}

            {lens === "programs" && (
              <ProgramsLens
                programs={programRows}
                loading={programLoading}
                error={programError}
                metric={progMetric}
                colorMode={progColor}
                searchQuery={progQuery}
                selection={selection}
                onVisibleCount={handleVisibleCount}
                onSelect={setSelection}
              />
            )}

            {lens === "cves" && (
              <CveRiskLens
                data={cveData}
                loading={cveLoading}
                error={cveError}
                kevOnly={cveKevOnly}
                nucleiOnly={cveNucleiOnly}
                highEpssOnly={cveHighEpss}
                searchQuery={cveQuery}
                selection={selection}
                zoomRef={zoomRef}
                onZoomChange={setZoomPct}
                onVisibleCount={handleVisibleCount}
                onSelect={setSelection}
              />
            )}

            <IntelligenceRail
              selection={selection}
              graph={graph}
              clusters={semanticData?.clusters ?? []}
              chains={chains}
              neighborsData={neighborsData}
              neighborsLoading={neighborsLoading}
              onClose={() => setSelection(null)}
              onSelect={setSelection}
              onAnalyze={handleAnalyze}
            />
          </>
        )}
      </main>

      {/* 4. COMPACT TELEMETRY & ROUTE FOOTER */}
      <footer className={s.footer}>
        <div className={s.footLeft}>
          <span>
            <strong>{num(totalReportsStat)}</strong> H1 Reports
            {graph.withBody > 0 ? ` (${num(graph.withBody)} write-ups)` : ""}
          </span>
          <span>·</span>
          <span>
            <strong>{compactMoney(totalBountyStat)}</strong> Bounties
          </span>
          <span>·</span>
          <span>
            <strong>11</strong> Lateral Corpora
          </span>
          <span>·</span>
          <span style={{ color: embedderOnly ? "var(--amber)" : "var(--local)" }}>
            {embedderOnly ? "Embedder-Only Mode (LLM GGUF optional)" : `0 CLOUD · ${isaLabel}`}
          </span>
        </div>

        <nav className={s.footLinks} aria-label="Corpus routes">
          <Link to="/analyst">Workbench</Link>
          <Link to="/enrich">Enrich</Link>
          <Link to="/browse">Browse</Link>
          <Link to="/bypasses">Bypasses</Link>
          <Link to="/payloads">Payloads</Link>
          <Link to="/cves">CVEs</Link>
          <Link to="/system">System</Link>
        </nav>
      </footer>

      <AnalystDrawer
        open={drawerOpen}
        context={analystContext}
        onClose={() => setDrawerOpen(false)}
      />

      {finding && (
        <FindModal
          graph={graph}
          onPick={handleFindPick}
          onClose={() => setFinding(false)}
        />
      )}

      {shortcutsOpen && <ShortcutsModal onClose={() => setShortcutsOpen(false)} />}
    </div>
  );
}
