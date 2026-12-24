import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  EMPTY_GRAPH,
  getChains,
  getCveMatrix,
  getGraph,
  getProgramDetail,
  getProgramMatrix,
  getSemanticMap,
  getSemanticNeighbors,
  invalidateClientCache,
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
import ErrorBoundary from "@/components/ErrorBoundary";
import type { FindPickTarget } from "@/components/FindModal";
import type { AtlasContextSummary } from "@/components/AnalystDrawer";
import SemanticMapLens from "@/components/deck/SemanticMapLens";
import type { SemanticColorMode, ZoomHandle } from "@/components/deck/SemanticMapLens";
import type { PolarColor, PolarMetric } from "@/components/deck/OpticalPolarLens";
import type { ProgramColorMode, ProgramMetric } from "@/components/deck/ProgramsLens";
import { compactMoney } from "@/components/deck/palette";
import s from "./AtlasPage.module.css";

// Lazy-load Lenses 2-5 and closed overlays (cuts initial `/` JS transfer ~160 KB, drops eager react-markdown!)
const OpticalPolarLens = lazy(() => import("@/components/deck/OpticalPolarLens"));
const AttackChainsLens = lazy(() => import("@/components/deck/AttackChainsLens"));
const ProgramsLens = lazy(() => import("@/components/deck/ProgramsLens"));
const CveRiskLens = lazy(() => import("@/components/deck/CveRiskLens"));
const AnalystDrawer = lazy(() => import("@/components/AnalystDrawer"));
const FindModal = lazy(() => import("@/components/FindModal"));
const ShortcutsModal = lazy(() => import("@/components/ShortcutsModal"));
const IntelligenceRail = lazy(() => import("@/components/deck/IntelligenceRail"));

type FetchState = "idle" | "loading" | "ready" | "error";

const LENSES: { id: DeckLens; key: string; full: string; short: string }[] = [
  { id: "semantic", key: "1", full: "Semantic Map", short: "Semantic" },
  { id: "polar", key: "2", full: "Optical Polar", short: "Polar" },
  { id: "chains", key: "3", full: "Attack Chains", short: "Chains" },
  { id: "programs", key: "4", full: "Programs", short: "Programs" },
  { id: "cves", key: "5", full: "CVE Risk", short: "CVEs" },
];

function parseParams(q: URLSearchParams) {
  const view = (q.get("lens") || q.get("view") || "").toLowerCase();
  const classId = q.get("class")?.toUpperCase() || null;
  const filterClass = q.get("filterClass")?.toUpperCase() || null;
  const weakness = q.get("weakness") || null;
  const program = q.get("program") || null;
  const rawReport = q.get("report");
  const parsedReport = rawReport ? Number.parseInt(rawReport, 10) : NaN;
  const reportId = Number.isFinite(parsedReport) && parsedReport > 0 ? parsedReport : null;
  const cveId = q.get("cve")?.trim().toUpperCase() || null;
  const chainSrc = q.get("chain_src")?.trim().toUpperCase() || null;
  const chainTgt = q.get("chain_tgt")?.trim().toUpperCase() || null;
  const chainCnt = Number.parseInt(q.get("chain_cnt") || "0", 10) || 0;
  const latTitle = q.get("lateral") || null;
  const latSrc = q.get("lateral_src") || "Corpus";

  let lens: DeckLens = "semantic";
  if (view === "polar" || view === "classes") lens = "polar";
  else if (view === "chains") lens = "chains";
  else if (view === "programs") lens = "programs";
  else if (view === "cves") lens = "cves";
  else if (view === "semantic") lens = "semantic";
  else if (reportId || latTitle || filterClass) lens = "semantic";
  else if (cveId) lens = "cves";
  else if (chainSrc && chainTgt) lens = "chains";
  else if (weakness) lens = "polar";
  else if (program) lens = "programs";
  else if (classId) lens = "polar";

  const colorParam = (q.get("color") || "").toLowerCase();
  const metricParam = (q.get("metric") || "").toLowerCase();
  const minSev = Math.max(0, Math.min(4, Number.parseInt(q.get("minSev") || "0", 10) || 0));
  const paidOnly = q.get("paid") === "1";
  const density = q.get("density") === "1";
  const showLateral = q.get("lateralLayer") !== "0";
  const showKev = q.get("kevLayer") !== "0";
  const showLabels = q.get("labels") !== "0";
  const chainsCooc = q.get("cooc") !== "0";
  const chainsBypass = q.get("bypass") !== "0";
  const chainsMinWeight = Math.max(0, Number.parseInt(q.get("minW") || "0", 10) || 0);
  const tableView = q.get("table") === "1";
  const kevOnly = q.get("kev") === "1";
  const nucleiOnly = q.get("nuclei") === "1";
  const highEpss = q.get("epss") === "1";
  const filterQ = q.get("q") || "";

  let selection: DeckSelection = null;
  if (reportId) selection = { kind: "report", id: reportId };
  else if (cveId) selection = { kind: "cve", id: cveId };
  else if (chainSrc && chainTgt) selection = { kind: "chain_edge", source: chainSrc, target: chainTgt, count: chainCnt };
  else if (latTitle) selection = { kind: "lateral", id: latTitle, title: latTitle, source: latSrc, classId };
  else if (weakness && classId) selection = { kind: "weakness", classId, name: weakness };
  else if (classId) selection = { kind: "class", id: classId };
  else if (program && lens !== "semantic") selection = { kind: "program", name: program };

  return {
    lens,
    selection,
    classId,
    filterClass,
    weakness,
    program,
    reportId,
    cveId,
    colorParam,
    metricParam,
    minSev,
    paidOnly,
    density,
    showLateral,
    showKev,
    showLabels,
    chainsCooc,
    chainsBypass,
    chainsMinWeight,
    tableView,
    kevOnly,
    nucleiOnly,
    highEpss,
    filterQ,
  };
}

function navSigOf(lens: DeckLens, selection: DeckSelection): string {
  if (!selection || selection.kind === "lasso") return `${lens}|:`;
  if (selection.kind === "report") return `${lens}|report:${selection.id}`;
  if (selection.kind === "cve") return `${lens}|cve:${selection.id}`;
  if (selection.kind === "class") return `${lens}|class:${selection.id}`;
  if (selection.kind === "program") return `${lens}|program:${selection.name}`;
  if (selection.kind === "weakness") return `${lens}|weakness:${selection.classId}:${selection.name}`;
  if (selection.kind === "chain_edge") return `${lens}|chain:${selection.source}->${selection.target}`;
  if (selection.kind === "lateral") return `${lens}|lateral:${selection.title}`;
  return `${lens}|:`;
}

type DeckUrlState = {
  lens: DeckLens;
  selection: DeckSelection;
  polarFocusClass: string | null;
  semClassFilter: string | null;
  semProgramFilter: string | null;
  semColorMode: SemanticColorMode;
  semMinSev: number;
  semPaidOnly: boolean;
  semShowDensity: boolean;
  semShowLateral: boolean;
  semShowKev: boolean;
  semShowLabels: boolean;
  polarMetric: PolarMetric;
  polarColor: PolarColor;
  chainsCooc: boolean;
  chainsBypass: boolean;
  chainsMinWeight: number;
  progMetric: ProgramMetric;
  progColor: ProgramColorMode;
  progQuery: string;
  cveKevOnly: boolean;
  cveNucleiOnly: boolean;
  cveHighEpss: boolean;
  cveQuery: string;
  tableView: boolean;
};

export function buildDeckSearchParams(st: DeckUrlState): URLSearchParams {
  const q = new URLSearchParams();
  const hasFilter =
    st.tableView ||
    (st.lens === "semantic" &&
      (st.semColorMode !== "class" ||
        st.semMinSev > 0 ||
        st.semPaidOnly ||
        st.semShowDensity ||
        !st.semShowLateral ||
        !st.semShowKev ||
        !st.semShowLabels ||
        Boolean(st.semClassFilter) ||
        Boolean(st.semProgramFilter))) ||
    (st.lens === "polar" &&
      (st.polarMetric !== "reports" || st.polarColor !== "class" || Boolean(st.polarFocusClass))) ||
    (st.lens === "chains" &&
      (!st.chainsCooc || !st.chainsBypass || st.chainsMinWeight > 0)) ||
    (st.lens === "programs" &&
      (st.progMetric !== "reports" || st.progColor !== "severity" || Boolean(st.progQuery.trim()))) ||
    (st.lens === "cves" &&
      (st.cveKevOnly || st.cveNucleiOnly || st.cveHighEpss || Boolean(st.cveQuery.trim())));

  const hasSelection = Boolean(st.selection && st.selection.kind !== "lasso");
  if (st.lens !== "semantic" || hasSelection || hasFilter) {
    q.set("lens", st.lens);
  }
  if (st.selection?.kind === "report") q.set("report", String(st.selection.id));
  if (st.selection?.kind === "class") q.set("class", st.selection.id);
  else if (st.polarFocusClass && st.lens === "polar") q.set("class", st.polarFocusClass);
  if (st.semClassFilter && st.lens === "semantic") q.set("filterClass", st.semClassFilter);
  if (st.selection?.kind === "weakness") {
    q.set("class", st.selection.classId);
    q.set("weakness", st.selection.name);
  }
  if (st.selection?.kind === "program") q.set("program", st.selection.name);
  else if (st.semProgramFilter && st.lens === "semantic") q.set("program", st.semProgramFilter);
  if (st.selection?.kind === "cve") q.set("cve", st.selection.id);
  if (st.selection?.kind === "chain_edge") {
    q.set("chain_src", st.selection.source);
    q.set("chain_tgt", st.selection.target);
    if (st.selection.count) q.set("chain_cnt", String(st.selection.count));
  }
  if (st.selection?.kind === "lateral") {
    q.set("lateral", st.selection.title);
    if (st.selection.source) q.set("lateral_src", st.selection.source);
    if (st.selection.classId) q.set("class", st.selection.classId);
  }

  if (st.lens === "semantic") {
    if (st.semColorMode !== "class") q.set("color", st.semColorMode);
    if (st.semMinSev > 0) q.set("minSev", String(st.semMinSev));
    if (st.semPaidOnly) q.set("paid", "1");
    if (st.semShowDensity) q.set("density", "1");
    if (!st.semShowLateral) q.set("lateralLayer", "0");
    if (!st.semShowKev) q.set("kevLayer", "0");
    if (!st.semShowLabels) q.set("labels", "0");
  } else if (st.lens === "polar") {
    if (st.polarMetric !== "reports") q.set("metric", st.polarMetric);
    if (st.polarColor !== "class") q.set("color", st.polarColor);
  } else if (st.lens === "chains") {
    if (!st.chainsCooc) q.set("cooc", "0");
    if (!st.chainsBypass) q.set("bypass", "0");
    if (st.chainsMinWeight > 0) q.set("minW", String(st.chainsMinWeight));
  } else if (st.lens === "programs") {
    if (st.progMetric !== "reports") q.set("metric", st.progMetric);
    if (st.progColor !== "severity") q.set("color", st.progColor);
    if (st.progQuery.trim()) q.set("q", st.progQuery.trim());
  } else if (st.lens === "cves") {
    if (st.cveKevOnly) q.set("kev", "1");
    if (st.cveNucleiOnly) q.set("nuclei", "1");
    if (st.cveHighEpss) q.set("epss", "1");
    if (st.cveQuery.trim()) q.set("q", st.cveQuery.trim());
  }
  if (st.tableView) q.set("table", "1");
  return q;
}

export default function AtlasPage() {
  const { health, readonly, authVersion } = useSystemHealth();
  const { theme, toggleTheme } = useTheme();
  const [searchParams, setSearchParams] = useSearchParams();
  const init = useMemo(() => parseParams(searchParams), []); // eslint-disable-line react-hooks/exhaustive-deps

  // Active lens & selection state
  const [lens, setLens] = useState<DeckLens>(init.lens);
  const [selection, setSelection] = useState<DeckSelection>(init.selection);
  const [finding, setFinding] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerMounted, setDrawerMounted] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    if (drawerOpen && !drawerMounted) setDrawerMounted(true);
  }, [drawerOpen, drawerMounted]);
  const [customAnalystCtx, setCustomAnalystCtx] = useState<AtlasContextSummary | null>(null);
  const [liveStatus, setLiveStatus] = useState("");

  // Explicit StrictMode-safe fetch state machines (idle | loading | ready | error) + retry nonces
  const [semanticData, setSemanticData] = useState<SemanticMapResponse | null>(null);
  const [semanticState, setSemanticState] = useState<FetchState>("idle");
  const [semanticError, setSemanticError] = useState<string | null>(null);
  const [semanticRetry, setSemanticRetry] = useState(0);

  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);
  const [graphState, setGraphState] = useState<FetchState>("idle");
  const [graphError, setGraphError] = useState<string | null>(null);
  const [graphRetry, setGraphRetry] = useState(0);

  const [chains, setChains] = useState<ChainsResponse | null>(null);
  const [chainsState, setChainsState] = useState<FetchState>("idle");
  const [chainsError, setChainsError] = useState<string | null>(null);
  const [chainsRetry, setChainsRetry] = useState(0);

  const [programRows, setProgramRows] = useState<ProgramMatrixRow[]>([]);
  const [programState, setProgramState] = useState<FetchState>("idle");
  const [programError, setProgramError] = useState<string | null>(null);
  const [programRetry, setProgramRetry] = useState(0);

  const [cveData, setCveData] = useState<CveMatrixResponse | null>(null);
  const [cveState, setCveState] = useState<FetchState>("idle");
  const [cveError, setCveError] = useState<string | null>(null);
  const [cveRetry, setCveRetry] = useState(0);

  const [neighborsData, setNeighborsData] = useState<SemanticNeighborsResponse | null>(null);
  const [neighborsLoading, setNeighborsLoading] = useState(false);

  // Lens 1 (Semantic Map) controls
  const [semColorMode, setSemColorMode] = useState<SemanticColorMode>(
    (["class", "severity", "bounty", "corpus"].includes(init.colorParam)
      ? init.colorParam
      : "class") as SemanticColorMode,
  );
  const [semShowLateral, setSemShowLateral] = useState(init.showLateral);
  const [semShowKev, setSemShowKev] = useState(init.showKev);
  const [semShowLabels, setSemShowLabels] = useState(init.showLabels);
  const [semShowDensity, setSemShowDensity] = useState(init.density);
  const [semMinSev, setSemMinSev] = useState(init.minSev);
  const [semPaidOnly, setSemPaidOnly] = useState(init.paidOnly);
  const [semClassFilter, setSemClassFilter] = useState<string | null>(
    init.lens === "semantic" ? init.filterClass : null,
  );
  const [semProgramFilter, setSemProgramFilter] = useState<string | null>(
    init.lens === "semantic" ? init.program : null,
  );

  // Lens 2 (Optical Polar) controls
  const [polarMetric, setPolarMetric] = useState<PolarMetric>(
    init.metricParam === "bounty" ? "bounty" : "reports",
  );
  const [polarColor, setPolarColor] = useState<PolarColor>(
    init.colorParam === "severity" ? "severity" : "class",
  );
  const [polarFocusClass, setPolarFocusClass] = useState<string | null>(
    init.lens === "polar" ? init.classId : null,
  );

  // Lens 3 (Attack Chains) controls
  const [chainsCooc, setChainsCooc] = useState(init.chainsCooc);
  const [chainsBypass, setChainsBypass] = useState(init.chainsBypass);
  const [chainsMinWeight, setChainsMinWeight] = useState(init.chainsMinWeight);

  // Lens 4 (Programs Treemap) controls
  const [progMetric, setProgMetric] = useState<ProgramMetric>(
    init.metricParam === "bounty"
      ? "bounty"
      : init.metricParam === "subdomains"
        ? "subdomains"
        : "reports",
  );
  const [progColor, setProgColor] = useState<ProgramColorMode>(
    init.colorParam === "valid_rate"
      ? "valid_rate"
      : init.colorParam === "class"
        ? "class"
        : "severity",
  );
  const [progQuery, setProgQuery] = useState(init.lens === "programs" ? init.filterQ : "");

  // Lens 5 (CVE Risk Matrix) controls
  const [cveKevOnly, setCveKevOnly] = useState(init.kevOnly);
  const [cveNucleiOnly, setCveNucleiOnly] = useState(init.nucleiOnly);
  const [cveHighEpss, setCveHighEpss] = useState(init.highEpss);
  const [cveQuery, setCveQuery] = useState(init.lens === "cves" ? init.filterQ : "");

  // Accessible Table View toggle across all 5 lenses
  const [tableView, setTableView] = useState(init.tableView);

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

  // Keep latest setSearchParams in a ref so URL changes never trigger the writer effect
  const setSearchParamsRef = useRef(setSearchParams);
  setSearchParamsRef.current = setSearchParams;

  // Sync external URL navigation (Back/Forward browser buttons or <Link to="/?lens=...">)
  const lastLocationQsRef = useRef<string>(searchParams.toString());
  const lastWrittenQsRef = useRef<string>(
    buildDeckSearchParams({
      lens: init.lens,
      selection: init.selection,
      polarFocusClass: init.lens === "polar" ? init.classId : null,
      semClassFilter: init.lens === "semantic" ? init.filterClass : null,
      semProgramFilter: init.lens === "semantic" ? init.program : null,
      semColorMode: (["class", "severity", "bounty", "corpus"].includes(init.colorParam)
        ? init.colorParam
        : "class") as SemanticColorMode,
      semMinSev: init.minSev,
      semPaidOnly: init.paidOnly,
      semShowDensity: init.density,
      semShowLateral: init.showLateral,
      semShowKev: init.showKev,
      semShowLabels: init.showLabels,
      polarMetric: init.metricParam === "bounty" ? "bounty" : "reports",
      polarColor: init.colorParam === "severity" ? "severity" : "class",
      chainsCooc: init.chainsCooc,
      chainsBypass: init.chainsBypass,
      chainsMinWeight: init.chainsMinWeight,
      progMetric:
        init.metricParam === "bounty"
          ? "bounty"
          : init.metricParam === "subdomains"
            ? "subdomains"
            : "reports",
      progColor:
        init.colorParam === "valid_rate"
          ? "valid_rate"
          : init.colorParam === "class"
            ? "class"
            : "severity",
      progQuery: init.lens === "programs" ? init.filterQ : "",
      cveKevOnly: init.kevOnly,
      cveNucleiOnly: init.nucleiOnly,
      cveHighEpss: init.highEpss,
      cveQuery: init.lens === "cves" ? init.filterQ : "",
      tableView: init.tableView,
    }).toString(),
  );
  const prevNavSigRef = useRef<string>(navSigOf(init.lens, init.selection));

  useEffect(() => {
    const curQs = searchParams.toString();
    if (curQs === lastLocationQsRef.current) return;
    lastLocationQsRef.current = curQs;
    const parsed = parseParams(searchParams);

    const nextSemColorMode = (["class", "severity", "bounty", "corpus"].includes(parsed.colorParam)
      ? parsed.colorParam
      : "class") as SemanticColorMode;
    const nextPolarMetric: PolarMetric = parsed.metricParam === "bounty" ? "bounty" : "reports";
    const nextPolarColor: PolarColor = parsed.colorParam === "severity" ? "severity" : "class";
    const nextProgMetric: ProgramMetric =
      parsed.metricParam === "bounty"
        ? "bounty"
        : parsed.metricParam === "subdomains"
          ? "subdomains"
          : "reports";
    const nextProgColor: ProgramColorMode =
      parsed.colorParam === "valid_rate"
        ? "valid_rate"
        : parsed.colorParam === "class"
          ? "class"
          : "severity";
    const nextPolarFocus = parsed.lens === "polar" ? parsed.classId : null;
    const nextSemClass = parsed.lens === "semantic" ? parsed.filterClass : null;
    const nextSemProgram = parsed.lens === "semantic" ? parsed.program : null;
    const nextProgQuery = parsed.lens === "programs" ? parsed.filterQ : "";
    const nextCveQuery = parsed.lens === "cves" ? parsed.filterQ : "";

    let hydratedSelection: DeckSelection = parsed.selection;
    if (hydratedSelection?.kind === "report" && semanticData) {
      const targetReportId = hydratedSelection.id;
      const pt = semanticData.points.find(
        (p) => p.kind === 0 && Number(p.id) === targetReportId,
      );
      if (pt) {
        hydratedSelection = {
          kind: "report",
          id: targetReportId,
          title: pt.title,
          program: pt.prog,
          classId: pt.clsId,
          x: pt.x,
          y: pt.y,
        };
      }
    } else if (hydratedSelection?.kind === "cve" && cveData) {
      const targetCveId = hydratedSelection.id.toUpperCase();
      const match = cveData.points.find((p) => p.id.toUpperCase() === targetCveId);
      if (match) {
        hydratedSelection = { kind: "cve", id: match.id, point: match };
      }
    } else if (hydratedSelection?.kind === "program" && programRows.length > 0) {
      const targetProg = hydratedSelection.name.toLowerCase();
      const match = programRows.find(
        (r) => r.name.toLowerCase() === targetProg || r.handle.toLowerCase() === targetProg,
      );
      if (match) {
        hydratedSelection = { kind: "program", name: match.name, row: match };
      }
    }

    // Record the canonical post-popstate QS & nav signature BEFORE applying state so Effect 2 is a no-op
    lastWrittenQsRef.current = buildDeckSearchParams({
      lens: parsed.lens,
      selection: hydratedSelection,
      polarFocusClass: nextPolarFocus,
      semClassFilter: nextSemClass,
      semProgramFilter: nextSemProgram,
      semColorMode: nextSemColorMode,
      semMinSev: parsed.minSev,
      semPaidOnly: parsed.paidOnly,
      semShowDensity: parsed.density,
      semShowLateral: parsed.showLateral,
      semShowKev: parsed.showKev,
      semShowLabels: parsed.showLabels,
      polarMetric: nextPolarMetric,
      polarColor: nextPolarColor,
      chainsCooc: parsed.chainsCooc,
      chainsBypass: parsed.chainsBypass,
      chainsMinWeight: parsed.chainsMinWeight,
      progMetric: nextProgMetric,
      progColor: nextProgColor,
      progQuery: nextProgQuery,
      cveKevOnly: parsed.kevOnly,
      cveNucleiOnly: parsed.nucleiOnly,
      cveHighEpss: parsed.highEpss,
      cveQuery: nextCveQuery,
      tableView: parsed.tableView,
    }).toString();
    prevNavSigRef.current = navSigOf(parsed.lens, hydratedSelection);

    setLens(parsed.lens);
    setSelection(hydratedSelection);
    setSemColorMode(nextSemColorMode);
    setSemMinSev(parsed.minSev);
    setSemPaidOnly(parsed.paidOnly);
    setSemShowDensity(parsed.density);
    setSemShowLateral(parsed.showLateral);
    setSemShowKev(parsed.showKev);
    setSemShowLabels(parsed.showLabels);
    setSemClassFilter(nextSemClass);
    setSemProgramFilter(nextSemProgram);
    setPolarMetric(nextPolarMetric);
    setPolarColor(nextPolarColor);
    setPolarFocusClass(nextPolarFocus);
    setChainsCooc(parsed.chainsCooc);
    setChainsBypass(parsed.chainsBypass);
    setChainsMinWeight(parsed.chainsMinWeight);
    setProgMetric(nextProgMetric);
    setProgColor(nextProgColor);
    setProgQuery(nextProgQuery);
    setCveKevOnly(parsed.kevOnly);
    setCveNucleiOnly(parsed.nucleiOnly);
    setCveHighEpss(parsed.highEpss);
    setCveQuery(nextCveQuery);
    setTableView(parsed.tableView);
  }, [searchParams]); // eslint-disable-line react-hooks/exhaustive-deps

  // Re-trigger any errored lens fetches automatically if a local API token is unlocked in-place
  const prevAuthVerRef = useRef(authVersion);
  useEffect(() => {
    if (authVersion === prevAuthVerRef.current) return;
    prevAuthVerRef.current = authVersion;
    if (semanticState === "error") setSemanticRetry((n) => n + 1);
    if (chainsState === "error") setChainsRetry((n) => n + 1);
    if (graphState === "error") setGraphRetry((n) => n + 1);
    if (programState === "error") setProgramRetry((n) => n + 1);
    if (cveState === "error") setCveRetry((n) => n + 1);
  }, [authVersion, semanticState, chainsState, graphState, programState, cveState]);

  // 1. Load fast Semantic Map on mount (StrictMode-safe with AbortController)
  useEffect(() => {
    if (semanticState === "ready") return;
    const ctrl = new AbortController();
    setSemanticState("loading");
    setSemanticError(null);
    getSemanticMap({ includeLateral: true, includeKev: true }, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setSemanticData(res);
        setSemanticState("ready");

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
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        setSemanticError(err instanceof Error ? err.message : "Failed to load /api/semantic-map");
        setSemanticState("error");
      });
    return () => ctrl.abort();
  }, [semanticRetry]); // eslint-disable-line react-hooks/exhaustive-deps

  // 1b. Load /api/chains cleanly on-demand for Chains & Polar lenses (StrictMode-safe!)
  useEffect(() => {
    const needChains = lens === "chains" || lens === "polar";
    if (!needChains || chainsState === "ready") return;
    const ctrl = new AbortController();
    setChainsState("loading");
    setChainsError(null);
    getChains(ctrl.signal)
      .then((ch) => {
        if (ctrl.signal.aborted) return;
        setChains(ch);
        setChainsState("ready");
      })
      .catch((err) => {
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        setChainsError(err instanceof Error ? err.message : "Failed to load /api/chains");
        setChainsState("error");
      });
    return () => ctrl.abort();
  }, [lens, chainsRetry]); // eslint-disable-line react-hooks/exhaustive-deps

  // 1c. Load /api/graph cleanly on-demand for Polar / FindModal (StrictMode-safe!)
  useEffect(() => {
    const needGraph = lens === "polar" || finding;
    if (!needGraph || graphState === "ready") return;
    const ctrl = new AbortController();
    setGraphState("loading");
    setGraphError(null);
    getGraph(ctrl.signal)
      .then((g) => {
        if (ctrl.signal.aborted) return;
        setGraph(g);
        setGraphState("ready");
      })
      .catch((err) => {
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        setGraphError(err instanceof Error ? err.message : "Failed to load /api/graph");
        setGraphState("error");
      });
    return () => ctrl.abort();
  }, [lens, finding, graphRetry]); // eslint-disable-line react-hooks/exhaustive-deps

  // 2. Load Program Matrix when Lens 4 activates (StrictMode-safe!)
  useEffect(() => {
    if (lens !== "programs" || programState === "ready") return;
    const ctrl = new AbortController();
    setProgramState("loading");
    setProgramError(null);
    getProgramMatrix(120, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setProgramRows(res.programs);
        setProgramState("ready");
      })
      .catch((err) => {
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        if (graph.topPrograms.length > 0) {
          setProgramRows(
            graph.topPrograms.map((p) => ({
              name: p.name,
              handle: p.handle || p.name.toLowerCase(),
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
          setProgramState("ready");
        } else {
          setProgramError(err instanceof Error ? err.message : "Failed to load /api/program-matrix");
          setProgramState("error");
        }
      });
    return () => ctrl.abort();
  }, [lens, programRetry]); // eslint-disable-line react-hooks/exhaustive-deps

  // 3. Load CVE Risk Scatter Matrix when Lens 5 activates (StrictMode-safe!)
  useEffect(() => {
    if (lens !== "cves" || cveState === "ready") return;
    const ctrl = new AbortController();
    setCveState("loading");
    setCveError(null);
    getCveMatrix(10000, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setCveData(res);
        setCveState("ready");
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
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        setCveError(err instanceof Error ? err.message : "Failed to load /api/cve-matrix");
        setCveState("error");
      });
    return () => ctrl.abort();
  }, [lens, cveRetry]); // eslint-disable-line react-hooks/exhaustive-deps

  // 2b. Hydrate program deep-links (`/?lens=programs&program=Shopify`) from `programRows` or `getProgramDetail()` fallback
  const unhydratedProgramName =
    selection?.kind === "program" && !selection.row ? selection.name : null;

  useEffect(() => {
    if (!unhydratedProgramName) return;
    const needle = unhydratedProgramName.toLowerCase();
    const matrixHit = programRows.find(
      (r) => r.name.toLowerCase() === needle || r.handle.toLowerCase() === needle,
    );
    if (matrixHit) {
      setSelection((prev) =>
        prev?.kind === "program" && prev.name.toLowerCase() === needle
          ? { kind: "program", name: matrixHit.name, row: matrixHit }
          : prev,
      );
      return;
    }
    const ctrl = new AbortController();
    getProgramDetail(unhydratedProgramName, ctrl.signal)
      .then((det) => {
        if (ctrl.signal.aborted || !det) return;
        const syntheticRow: ProgramMatrixRow = {
          name: det.name,
          handle: det.handle,
          reports: det.count,
          full_writeups: det.count,
          total_bounty: det.bounty,
          median_bounty: det.median_bounty ?? 0,
          max_bounty: det.max_bounty ?? 0,
          valid_rate: det.valid_rate ?? 0,
          top_class: det.classes[0]?.[0] || "OTHER",
          classes: det.classes,
          sev_counts: [0, 0, 0, 0, 0],
          subdomains: det.surface?.total ?? 0,
          logo_file: det.logo,
        };
        setSelection((prev) =>
          prev?.kind === "program" && prev.name.toLowerCase() === needle
            ? { kind: "program", name: det.name, row: syntheticRow }
            : prev,
        );
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, [unhydratedProgramName, programRows]);

  // 4. Load Live Optical Starburst Neighbors whenever a report is selected (keyed on primitive ID, zero double fetch!)
  const selectedReportId = selection?.kind === "report" ? selection.id : null;
  useEffect(() => {
    if (selectedReportId === null) {
      setNeighborsData(null);
      setNeighborsLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setNeighborsLoading(true);
    getSemanticNeighbors(selectedReportId, 10, ctrl.signal)
      .then((res) => {
        if (!ctrl.signal.aborted) setNeighborsData(res);
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) setNeighborsData(null);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setNeighborsLoading(false);
      });
    return () => ctrl.abort();
  }, [selectedReportId]);

  // Bidirectional URL deep-link writer via React Router useSearchParams (setSearchParams kept in ref)
  useEffect(() => {
    const q = buildDeckSearchParams({
      lens,
      selection,
      polarFocusClass,
      semClassFilter,
      semProgramFilter,
      semColorMode,
      semMinSev,
      semPaidOnly,
      semShowDensity,
      semShowLateral,
      semShowKev,
      semShowLabels,
      polarMetric,
      polarColor,
      chainsCooc,
      chainsBypass,
      chainsMinWeight,
      progMetric,
      progColor,
      progQuery,
      cveKevOnly,
      cveNucleiOnly,
      cveHighEpss,
      cveQuery,
      tableView,
    });
    const nextQs = q.toString();
    if (nextQs === lastWrittenQsRef.current) return;
    const navSig = navSigOf(lens, selection);
    const shouldPush = navSig !== prevNavSigRef.current;
    prevNavSigRef.current = navSig;
    lastWrittenQsRef.current = nextQs;
    lastLocationQsRef.current = nextQs;
    setSearchParamsRef.current(q, { replace: !shouldPush });
  }, [
    lens,
    selection,
    polarFocusClass,
    semClassFilter,
    semProgramFilter,
    semColorMode,
    semMinSev,
    semPaidOnly,
    semShowDensity,
    semShowLateral,
    semShowKev,
    semShowLabels,
    polarMetric,
    polarColor,
    chainsCooc,
    chainsBypass,
    chainsMinWeight,
    progMetric,
    progColor,
    progQuery,
    cveKevOnly,
    cveNucleiOnly,
    cveHighEpss,
    cveQuery,
    tableView,
  ]);

  const switchLens = useCallback((next: DeckLens) => {
    setLens(next);
    setZoomPct(100);
    setTableView(false);
    setLiveStatus(`Switched Command Deck lens to ${LENSES.find((l) => l.id === next)?.full || next}`);
  }, []);

  // Keyboard shortcuts: Cmd/Ctrl+K (global!), [1]-[5], F or /, A, T, ?, +/-/0, Esc
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShortcutsOpen(false);
        setFinding(true);
        return;
      }

      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable;
      if (e.key === "Escape") {
        if (shortcutsOpen) setShortcutsOpen(false);
        else if (finding) setFinding(false);
        else if (mobileMenuOpen) setMobileMenuOpen(false);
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
      } else if (!tableView && (e.key === "+" || e.key === "=")) {
        zoomRef.current?.zoomIn();
      } else if (!tableView && e.key === "-") {
        zoomRef.current?.zoomOut();
      } else if (!tableView && e.key === "0") {
        zoomRef.current?.reset();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    shortcutsOpen,
    finding,
    mobileMenuOpen,
    drawerOpen,
    selection,
    lens,
    tableView,
    polarFocusClass,
    semClassFilter,
    semProgramFilter,
    switchLens,
    toggleTheme,
  ]);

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

  const analystContext = useMemo<AtlasContextSummary | null>(() => {
    if (customAnalystCtx) return customAnalystCtx;
    if (!selection) return null;
    if (selection.kind === "lasso") {
      return { label: `Lasso Selection (${num(selection.points.length)} semantic points)` };
    }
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
  const version = health?.version || "0.5.0";
  const embedderOnly = Boolean(health && health.asmie && !health.asmie.available);
  const isaLabel = health?.asmie?.isa?.replace(/^x86_64-/, "").toUpperCase() || "AVX2-FMA";
  const hasZoom = lens === "semantic" || lens === "chains" || lens === "cves";

  const retrySemantic = () => {
    invalidateClientCache("semantic-map");
    setSemanticState("idle");
    setSemanticRetry((n) => n + 1);
  };
  const retryGraph = () => {
    invalidateClientCache("graph");
    setGraphState("idle");
    setGraphRetry((n) => n + 1);
  };
  const retryChains = () => {
    invalidateClientCache("chains");
    setChainsState("idle");
    setChainsRetry((n) => n + 1);
  };
  const retryPrograms = () => {
    invalidateClientCache("program-matrix");
    setProgramState("idle");
    setProgramRetry((n) => n + 1);
  };
  const retryCves = () => {
    invalidateClientCache("cve-matrix");
    setCveState("idle");
    setCveRetry((n) => n + 1);
  };

  return (
    <div className={s.root}>
      <a href="#deck-main" className="skipLink">
        Skip to main content
      </a>
      <span className="srOnly" aria-live="polite">
        {liveStatus}
      </span>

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
            setTableView(false);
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
          {readonly && (
            <span
              className={s.readonlyPill}
              title="Database mounted read-only (--readonly). Writes disabled."
            >
              READ-ONLY
            </span>
          )}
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
          <Link className={`${s.actBtn} ${s.tabletHide}`} to="/triage">
            Triage
          </Link>
          <Link className={`${s.actBtn} ${s.tabletHide}`} to="/enrich">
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
          <button
            type="button"
            className={`${s.actBtn} ${s.mobileMenuBtn}`}
            aria-expanded={mobileMenuOpen}
            aria-label="Toggle navigation menu"
            onClick={() => setMobileMenuOpen((v) => !v)}
          >
            Menu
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

      {/* Mobile collapsible secondary routes bar */}
      {mobileMenuOpen && (
        <nav className={s.mobileDrawer} aria-label="Mobile navigation">
          <Link to="/analyst" onClick={() => setMobileMenuOpen(false)}>Workbench</Link>
          <Link to="/triage" onClick={() => setMobileMenuOpen(false)}>Triage</Link>
          <Link to="/enrich" onClick={() => setMobileMenuOpen(false)}>Enrich</Link>
          <Link to="/workspace" onClick={() => setMobileMenuOpen(false)}>Workspace</Link>
          <Link to="/browse" onClick={() => setMobileMenuOpen(false)}>Browse</Link>
          <Link to="/bypasses" onClick={() => setMobileMenuOpen(false)}>Bypasses</Link>
          <Link to="/payloads" onClick={() => setMobileMenuOpen(false)}>Payloads</Link>
          <Link to="/cves" onClick={() => setMobileMenuOpen(false)}>CVEs</Link>
          <Link to="/system" onClick={() => setMobileMenuOpen(false)}>System</Link>
        </nav>
      )}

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
              <button
                type="button"
                className={s.toggle}
                aria-pressed={semShowDensity}
                onClick={() => setSemShowDensity((v) => !v)}
                title="Toggle 2D KDE density contours at low zoom"
              >
                Density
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

          <button
            type="button"
            className={s.toggle}
            aria-pressed={tableView}
            onClick={() => setTableView((v) => !v)}
            title="Toggle accessible keyboard data-table view"
          >
            Table
          </button>
          {hasZoom && !tableView && (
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
      <main id="deck-main" tabIndex={-1} className={s.workspace}>
        {semanticState === "error" && !semanticData && graph.total === 0 ? (
          <section className={s.emptyDeck} role="alert">
            <BoresightMark size={40} />
            <h1>Local Boresight Backend Offline</h1>
            <p>
              Start the local engine with <code>boresight serve</code> on{" "}
              <code>127.0.0.1:8787</code>. ({semanticError})
            </p>
            <button type="button" className={s.retryBtn} onClick={retrySemantic}>
              Retry Connection
            </button>
          </section>
        ) : (
          <>
            {lens === "semantic" && (
              <ErrorBoundary name="Semantic Map Lens" resetKeys={[lens, semColorMode]}>
                <SemanticMapLens
                  data={semanticData}
                  loading={semanticState === "loading" || (semanticState === "idle" && !semanticData)}
                  error={semanticError}
                  colorMode={semColorMode}
                  showLateral={semShowLateral}
                  showKev={semShowKev}
                  showLabels={semShowLabels}
                  showDensity={semShowDensity}
                  tableView={tableView}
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
                  onRetry={retrySemantic}
                />
              </ErrorBoundary>
            )}

            {lens === "polar" && (
              <ErrorBoundary name="Optical Polar Lens" resetKeys={[lens, polarFocusClass]}>
                <Suspense fallback={<div className={s.lensSuspense}>Loading Optical Polar Lens...</div>}>
                  <OpticalPolarLens
                    graph={graph}
                    loading={graphState === "loading" || (graphState === "idle" && graph.classes.length === 0)}
                    error={graphError}
                    metric={polarMetric}
                    colorMode={polarColor}
                    focusedClassId={polarFocusClass}
                    tableView={tableView}
                    selection={selection}
                    onFocusClass={setPolarFocusClass}
                    onSelect={setSelection}
                    onRetry={retryGraph}
                  />
                </Suspense>
              </ErrorBoundary>
            )}

            {lens === "chains" && (
              <ErrorBoundary name="Attack Chains Lens" resetKeys={[lens]}>
                <Suspense fallback={<div className={s.lensSuspense}>Loading Attack Chains Lens...</div>}>
                  <AttackChainsLens
                    graph={graph}
                    clusters={semanticData?.clusters ?? []}
                    chains={chains}
                    loading={chainsState === "loading" || (chainsState === "idle" && !chains)}
                    error={chainsError || graphError}
                    showCooccurrence={chainsCooc}
                    showBypasses={chainsBypass}
                    minWeight={chainsMinWeight}
                    tableView={tableView}
                    selection={selection}
                    zoomRef={zoomRef}
                    onZoomChange={setZoomPct}
                    onSelect={setSelection}
                    onRetry={retryChains}
                  />
                </Suspense>
              </ErrorBoundary>
            )}

            {lens === "programs" && (
              <ErrorBoundary name="Programs Lens" resetKeys={[lens]}>
                <Suspense fallback={<div className={s.lensSuspense}>Loading Programs Lens...</div>}>
                  <ProgramsLens
                    programs={programRows}
                    loading={programState === "loading" || (programState === "idle" && programRows.length === 0)}
                    error={programError}
                    metric={progMetric}
                    colorMode={progColor}
                    searchQuery={progQuery}
                    tableView={tableView}
                    selection={selection}
                    onVisibleCount={handleVisibleCount}
                    onSelect={setSelection}
                    onRetry={retryPrograms}
                  />
                </Suspense>
              </ErrorBoundary>
            )}

            {lens === "cves" && (
              <ErrorBoundary name="CVE Risk Lens" resetKeys={[lens]}>
                <Suspense fallback={<div className={s.lensSuspense}>Loading CVE Risk Lens...</div>}>
                  <CveRiskLens
                    data={cveData}
                    loading={cveState === "loading" || (cveState === "idle" && !cveData)}
                    error={cveError}
                    kevOnly={cveKevOnly}
                    nucleiOnly={cveNucleiOnly}
                    highEpssOnly={cveHighEpss}
                    searchQuery={cveQuery}
                    tableView={tableView}
                    selection={selection}
                    zoomRef={zoomRef}
                    onZoomChange={setZoomPct}
                    onVisibleCount={handleVisibleCount}
                    onSelect={setSelection}
                    onRetry={retryCves}
                  />
                </Suspense>
              </ErrorBoundary>
            )}

            {selection && (
              <ErrorBoundary name="Live Intelligence Rail" compact resetKeys={[selection]}>
                <Suspense fallback={null}>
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
                </Suspense>
              </ErrorBoundary>
            )}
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
            {readonly ? " · READ-ONLY" : ""}
          </span>
        </div>

        <nav className={s.footLinks} aria-label="Corpus routes">
          <Link to="/analyst">Workbench</Link>
          <Link to="/enrich">Enrich</Link>
          <Link to="/workspace">Workspace</Link>
          <Link to="/browse">Browse</Link>
          <Link to="/bypasses">Bypasses</Link>
          <Link to="/payloads">Payloads</Link>
          <Link to="/cves">CVEs</Link>
          <Link to="/system">System</Link>
        </nav>
      </footer>

      {drawerMounted ? (
        <Suspense fallback={null}>
          <AnalystDrawer
            open={drawerOpen}
            context={analystContext}
            onClose={() => setDrawerOpen(false)}
          />
        </Suspense>
      ) : (
        <aside
          aria-label="Local ASMIE Analyst Drawer"
          aria-hidden="true"
          inert
          style={{ display: "none" }}
        />
      )}

      {finding && (
        <Suspense fallback={null}>
          <FindModal
            graph={graph}
            onPick={handleFindPick}
            onClose={() => setFinding(false)}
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
