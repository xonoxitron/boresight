import { useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";
import { num } from "@/lib/format";
import { SpatialGrid } from "@/lib/spatialGrid";
import { useTheme } from "@/lib/ThemeContext";
import type { CveMatrixPoint, CveMatrixResponse, DeckSelection } from "@/lib/types";
import type { ZoomHandle } from "./SemanticMapLens";
import { clamp, getOpticalCanvasColors, hexToRgba } from "./palette";
import s from "./deck.module.css";

type ViewBounds = {
  xMin: number;
  xMax: number;
  yMin: number; // log10(epss), e.g. -3 (0.1%) to 0 (100%)
  yMax: number;
};

type PreppedCve = {
  pt: CveMatrixPoint;
  x: number;
  y: number;
};

const DEFAULT_BOUNDS_BASE: ViewBounds = {
  xMin: 1998.5,
  xMax: 2026.8,
  yMin: -3.05,
  yMax: 0.12,
};

/** Compute dynamic CVE publication-year axis bounds from corpus data (future-proof beyond 2026). */
export function computeCveYearBounds(points: readonly CveMatrixPoint[]): {
  minYear: number;
  maxYear: number;
  bounds: ViewBounds;
} {
  let minYear = 1999;
  let maxYear = Math.max(2026, new Date().getUTCFullYear());
  for (let i = 0; i < points.length; i++) {
    const yr = points[i].year;
    if (Number.isFinite(yr) && yr >= 1990 && yr <= 2100) {
      if (yr < minYear) minYear = yr;
      if (yr > maxYear) maxYear = yr;
    }
  }
  return {
    minYear,
    maxYear,
    bounds: {
      xMin: minYear - 0.5,
      xMax: maxYear + 0.8,
      yMin: DEFAULT_BOUNDS_BASE.yMin,
      yMax: DEFAULT_BOUNDS_BASE.yMax,
    },
  };
}

function deterministicJitter(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) / 0xffffffff - 0.5) * 0.72;
}

function epssToLogY(epss: number): number {
  return Math.log10(clamp(epss > 0 ? epss : 0.001, 0.001, 1));
}

export default function CveRiskLens({
  data,
  loading,
  error,
  kevOnly,
  nucleiOnly,
  highEpssOnly,
  searchQuery,
  tableView = false,
  selection,
  zoomRef,
  onZoomChange,
  onVisibleCount,
  onSelect,
  onRetry,
}: {
  data: CveMatrixResponse | null;
  loading: boolean;
  error: string | null;
  kevOnly: boolean;
  nucleiOnly: boolean;
  highEpssOnly: boolean;
  searchQuery: string;
  tableView?: boolean;
  selection: DeckSelection;
  zoomRef: RefObject<ZoomHandle | null>;
  onZoomChange: (pct: number) => void;
  onVisibleCount: (visible: number, total: number) => void;
  onSelect: (sel: DeckSelection) => void;
  onRetry?: () => void;
}) {
  const { theme } = useTheme();
  const pal = useMemo(() => getOpticalCanvasColors(theme), [theme]);
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const baseCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const coordTextRef = useRef<HTMLSpanElement>(null);

  const [size, setSize] = useState({ w: 1000, h: 680 });
  const [hover, setHover] = useState<{ pt: CveMatrixPoint; sx: number; sy: number } | null>(null);
  const [tableLimit, setTableLimit] = useState(120);

  const yearRange = useMemo(
    () => computeCveYearBounds(data?.points ?? []),
    [data],
  );
  const defaultBounds = yearRange.bounds;

  const boundsRef = useRef<ViewBounds>({ ...defaultBounds });
  const hoverRef = useRef<{ pt: CveMatrixPoint; sx: number; sy: number } | null>(null);
  const hoverRafRef = useRef<number>(0);
  const pendingPointerRef = useRef<{ sx: number; sy: number } | null>(null);
  const renderBaseRef = useRef<() => void>(() => {});
  const compositeRef = useRef<() => void>(() => {});

  const pointersRef = useRef<Map<number, { x: number; y: number }>>(new Map());
  const pinchStartRef = useRef<{ dist: number; bounds: ViewBounds; midX: number; midY: number } | null>(null);

  // Sync default bounds when dynamic maxYear grows beyond initial bounds
  useEffect(() => {
    const b = boundsRef.current;
    if (b.xMax < defaultBounds.xMax || b.xMin > defaultBounds.xMin) {
      boundsRef.current = { ...defaultBounds };
    }
  }, [defaultBounds]);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const r = entries[0]?.contentRect;
      if (r && r.width > 0 && r.height > 0) {
        setSize({ w: Math.round(r.width), h: Math.round(r.height) });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    return () => {
      if (hoverRafRef.current) cancelAnimationFrame(hoverRafRef.current);
      if (baseCanvasRef.current) {
        baseCanvasRef.current.width = 0;
        baseCanvasRef.current.height = 0;
        baseCanvasRef.current = null;
      }
    };
  }, []);

  // Precompute deterministic jittered coordinates for all points
  const prepped = useMemo<PreppedCve[]>(() => {
    if (!data?.points.length) return [];
    const q = searchQuery.trim().toLowerCase();
    const out: PreppedCve[] = [];
    for (let i = 0; i < data.points.length; i++) {
      const pt = data.points[i];
      if (kevOnly && !pt.kev) continue;
      if (nucleiOnly && !pt.has_check) continue;
      if (highEpssOnly && pt.epss < 0.1) continue;
      if (
        q &&
        !pt.id.toLowerCase().includes(q) &&
        !pt.product.toLowerCase().includes(q) &&
        !pt.name.toLowerCase().includes(q)
      ) {
        continue;
      }
      out.push({
        pt,
        x: clamp(pt.year, yearRange.minYear, yearRange.maxYear) + deterministicJitter(pt.id),
        y: epssToLogY(pt.epss),
      });
    }
    return out;
  }, [data, kevOnly, nucleiOnly, highEpssOnly, searchQuery, yearRange.minYear, yearRange.maxYear]);

  // O(1) 2D spatial index over prepped CVE points
  const spatialGrid = useMemo(() => {
    const wrapped = prepped.map((entry) => ({ x: entry.x, y: entry.y, item: entry }));
    return new SpatialGrid(
      wrapped,
      {
        minX: defaultBounds.xMin,
        maxX: defaultBounds.xMax,
        minY: defaultBounds.yMin,
        maxY: defaultBounds.yMax,
      },
      64,
      64,
    );
  }, [prepped, defaultBounds]);

  useEffect(() => {
    onVisibleCount(prepped.length, data?.points.length ?? 0);
  }, [prepped.length, data?.points.length, onVisibleCount]);

  // Plot padding inside canvas (kept exact for Playwright CVE-2021-41773 click calibration)
  const pad = { left: 66, right: 24, top: 24, bottom: 72 };

  const dataToScreen = useCallback(
    (dx: number, dy: number, b: ViewBounds, w: number, h: number): [number, number] => {
      const pw = Math.max(1, w - pad.left - pad.right);
      const ph = Math.max(1, h - pad.top - pad.bottom);
      const sx = pad.left + ((dx - b.xMin) / (b.xMax - b.xMin)) * pw;
      const sy = pad.top + ((b.yMax - dy) / (b.yMax - b.yMin)) * ph;
      return [sx, sy];
    },
    [pad.left, pad.right, pad.top, pad.bottom],
  );

  const screenToData = useCallback(
    (sx: number, sy: number, b: ViewBounds, w: number, h: number): [number, number] => {
      const pw = Math.max(1, w - pad.left - pad.right);
      const ph = Math.max(1, h - pad.top - pad.bottom);
      const dx = b.xMin + ((sx - pad.left) / pw) * (b.xMax - b.xMin);
      const dy = b.yMax - ((sy - pad.top) / ph) * (b.yMax - b.yMin);
      return [dx, dy];
    },
    [pad.left, pad.right, pad.top, pad.bottom],
  );

  const reportZoom = useCallback(() => {
    const curSpan = boundsRef.current.xMax - boundsRef.current.xMin;
    const defSpan = defaultBounds.xMax - defaultBounds.xMin;
    onZoomChange(Math.round((defSpan / Math.max(0.5, curSpan)) * 100));
  }, [onZoomChange, defaultBounds]);

  const zoomAt = useCallback(
    (factor: number, cxData?: number, cyData?: number) => {
      const b = boundsRef.current;
      const midX = cxData ?? (b.xMin + b.xMax) * 0.5;
      const midY = cyData ?? (b.yMin + b.yMax) * 0.5;
      const defXSpan = defaultBounds.xMax - defaultBounds.xMin;
      const defYSpan = defaultBounds.yMax - defaultBounds.yMin;
      const newXSpan = clamp((b.xMax - b.xMin) / factor, 1.8, defXSpan);
      const newYSpan = clamp((b.yMax - b.yMin) / factor, 0.7, defYSpan);
      const rx = (midX - b.xMin) / (b.xMax - b.xMin);
      const ry = (midY - b.yMin) / (b.yMax - b.yMin);
      let xMin = midX - rx * newXSpan;
      let xMax = xMin + newXSpan;
      let yMin = midY - ry * newYSpan;
      let yMax = yMin + newYSpan;
      if (xMin < defaultBounds.xMin) {
        xMin = defaultBounds.xMin;
        xMax = xMin + newXSpan;
      }
      if (xMax > defaultBounds.xMax) {
        xMax = defaultBounds.xMax;
        xMin = xMax - newXSpan;
      }
      if (yMin < defaultBounds.yMin) {
        yMin = defaultBounds.yMin;
        yMax = yMin + newYSpan;
      }
      if (yMax > defaultBounds.yMax) {
        yMax = defaultBounds.yMax;
        yMin = yMax - newYSpan;
      }
      boundsRef.current = { xMin, xMax, yMin, yMax };
      reportZoom();
      renderBaseRef.current();
      compositeRef.current();
    },
    [reportZoom, defaultBounds],
  );

  useImperativeHandle(
    zoomRef,
    () => ({
      zoomIn: () => zoomAt(1.4),
      zoomOut: () => zoomAt(1 / 1.4),
      reset: () => {
        boundsRef.current = { ...defaultBounds };
        reportZoom();
        renderBaseRef.current();
        compositeRef.current();
      },
    }),
    [zoomAt, reportZoom, defaultBounds],
  );

  // Offscreen static base canvas render
  const renderBase = useCallback(() => {
    const { w, h } = size;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const pw = Math.max(1, Math.round(w * dpr));
    const ph = Math.max(1, Math.round(h * dpr));

    if (!baseCanvasRef.current) {
      baseCanvasRef.current = document.createElement("canvas");
    }
    const base = baseCanvasRef.current;
    if (base.width !== pw || base.height !== ph) {
      base.width = pw;
      base.height = ph;
    }
    const ctx = base.getContext("2d");
    if (!ctx) return;

    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const b = boundsRef.current;
    const plotW = Math.max(1, w - pad.left - pad.right);
    const plotH = Math.max(1, h - pad.top - pad.bottom);

    // 1. Risk Band Tint above EPSS >= 10% (log10 = -1)
    const [, y10] = dataToScreen(b.xMin, -1, b, w, h);
    const [, yTop] = dataToScreen(b.xMin, 0, b, w, h);
    const bandTop = clamp(yTop, pad.top, pad.top + plotH);
    const bandBot = clamp(y10, pad.top, pad.top + plotH);
    if (bandBot > bandTop) {
      ctx.fillStyle = pal.riskBand;
      ctx.fillRect(pad.left, bandTop, plotW, bandBot - bandTop);
    }

    // 2. Horizontal Log-EPSS Grid Lines
    const epssTicks: [number, string][] = [
      [0, "100%"],
      [-0.30103, "50%"],
      [-1, "10%"],
      [-1.52288, "3%"],
      [-2, "1%"],
      [-2.52288, "0.3%"],
      [-3, "0.1%"],
    ];

    ctx.font = '500 10px "Recursive", ui-monospace, monospace';
    ctx.textBaseline = "middle";

    for (const [logVal, label] of epssTicks) {
      const [, gy] = dataToScreen(b.xMin, logVal, b, w, h);
      if (gy < pad.top - 4 || gy > pad.top + plotH + 4) continue;
      const isCrit = logVal === -1;
      ctx.beginPath();
      ctx.strokeStyle = isCrit ? hexToRgba(pal.kev, 0.42) : pal.gridLine;
      ctx.lineWidth = isCrit ? 1.1 : 0.8;
      ctx.setLineDash(isCrit ? [4, 4] : [2, 4]);
      ctx.moveTo(pad.left, gy);
      ctx.lineTo(w - pad.right, gy);
      ctx.stroke();
      ctx.setLineDash([]);

      ctx.fillStyle = isCrit ? pal.signal : pal.dim;
      ctx.textAlign = "right";
      ctx.fillText(label, pad.left - 8, gy);
    }

    // Y-axis rotated caption
    ctx.save();
    ctx.translate(16, pad.top + plotH * 0.5);
    ctx.rotate(-Math.PI / 2);
    ctx.textAlign = "center";
    ctx.fillStyle = pal.gridText;
    ctx.font = '600 9.5px "Recursive", ui-monospace, monospace';
    ctx.fillText("EPSS 30-DAY EXPLOIT PROBABILITY (LOG)", 0, 0);
    ctx.restore();

    // 3. Vertical Year Grid Lines
    const yearSpan = b.xMax - b.xMin;
    const yearStep = yearSpan > 16 ? 2 : 1;
    const startYear = Math.ceil(b.xMin);
    const endYear = Math.floor(b.xMax);

    for (let yr = startYear; yr <= endYear; yr++) {
      if (yr % yearStep !== 0) continue;
      const [gx] = dataToScreen(yr, b.yMin, b, w, h);
      if (gx < pad.left || gx > w - pad.right) continue;
      ctx.beginPath();
      ctx.strokeStyle = pal.gridLine;
      ctx.lineWidth = 0.8;
      ctx.moveTo(gx, pad.top);
      ctx.lineTo(gx, pad.top + plotH);
      ctx.stroke();

      ctx.fillStyle = pal.dim;
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.font = '500 10px "Recursive", ui-monospace, monospace';
      ctx.fillText(String(yr), gx, pad.top + plotH + 8);
    }

    ctx.strokeStyle = pal.lineHi;
    ctx.lineWidth = 1;
    ctx.strokeRect(pad.left, pad.top, plotW, plotH);

    // 4. Plot CVE Scatter Points
    ctx.save();
    ctx.beginPath();
    ctx.rect(pad.left, pad.top, plotW, plotH);
    ctx.clip();

    const selCveId = selection?.kind === "cve" ? selection.id.toUpperCase() : null;
    let selCoords: [number, number] | null = null;

    // Layer A: Non-KEV, Non-Check
    for (let i = 0; i < prepped.length; i++) {
      const { pt, x, y } = prepped[i];
      if (pt.kev || pt.has_check) continue;
      const [sx, sy] = dataToScreen(x, y, b, w, h);
      if (sx < pad.left - 6 || sx > w - pad.right + 6 || sy < pad.top - 6 || sy > pad.top + plotH + 6) continue;
      if (selCveId && pt.id.toUpperCase() === selCveId) selCoords = [sx, sy];
      const r = pt.cvss && pt.cvss >= 8 ? 2.6 : 1.9;
      ctx.fillStyle = pt.cvss && pt.cvss >= 7 ? hexToRgba(pal.amber, 0.72) : hexToRgba(pal.dim, 0.48);
      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Layer B: Ready Nuclei Checks (Non-KEV)
    for (let i = 0; i < prepped.length; i++) {
      const { pt, x, y } = prepped[i];
      if (pt.kev || !pt.has_check) continue;
      const [sx, sy] = dataToScreen(x, y, b, w, h);
      if (sx < pad.left - 8 || sx > w - pad.right + 8 || sy < pad.top - 8 || sy > pad.top + plotH + 8) continue;
      if (selCveId && pt.id.toUpperCase() === selCveId) selCoords = [sx, sy];
      const r = pt.cvss && pt.cvss >= 8 ? 3.4 : 2.7;
      ctx.fillStyle = hexToRgba(pal.signal, 0.88);
      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Layer C: CISA KEV Exploited in the Wild
    for (let i = 0; i < prepped.length; i++) {
      const { pt, x, y } = prepped[i];
      if (!pt.kev) continue;
      const [sx, sy] = dataToScreen(x, y, b, w, h);
      if (sx < pad.left - 10 || sx > w - pad.right + 10 || sy < pad.top - 10 || sy > pad.top + plotH + 10) continue;
      if (selCveId && pt.id.toUpperCase() === selCveId) selCoords = [sx, sy];

      if (pt.has_check) {
        ctx.beginPath();
        ctx.fillStyle = hexToRgba(pal.kev, 0.22);
        ctx.arc(sx, sy, 6.2, 0, Math.PI * 2);
        ctx.fill();

        ctx.beginPath();
        ctx.fillStyle = pal.kev;
        ctx.strokeStyle = pal.ink;
        ctx.lineWidth = 0.8;
        ctx.arc(sx, sy, 3.6, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      } else {
        ctx.beginPath();
        ctx.fillStyle = pal.bg;
        ctx.strokeStyle = pal.kev;
        ctx.lineWidth = 1.65;
        ctx.arc(sx, sy, 3.6, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
    }

    // Optical Reticle Lock on Selected CVE
    if (selCoords) {
      const [sx, sy] = selCoords;
      ctx.strokeStyle = pal.signal;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(sx, sy, 11, 0, Math.PI * 2);
      ctx.stroke();
      ctx.beginPath();
      ctx.strokeStyle = pal.ink;
      ctx.lineWidth = 1.2;
      ctx.moveTo(sx, sy - 16);
      ctx.lineTo(sx, sy - 7);
      ctx.moveTo(sx, sy + 7);
      ctx.lineTo(sx, sy + 16);
      ctx.moveTo(sx - 16, sy);
      ctx.lineTo(sx - 7, sy);
      ctx.moveTo(sx + 7, sy);
      ctx.lineTo(sx + 16, sy);
      ctx.stroke();
    }

    ctx.restore();
  }, [size, prepped, selection, pad.left, pad.right, pad.top, pad.bottom, dataToScreen, pal]);

  // Lightweight composite + hover highlight overlay
  const composite = useCallback(() => {
    const canvas = canvasRef.current;
    const base = baseCanvasRef.current;
    if (!canvas || !base) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const { w, h } = size;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const pw = Math.max(1, Math.round(w * dpr));
    const ph = Math.max(1, Math.round(h * dpr));
    if (canvas.width !== pw || canvas.height !== ph) {
      canvas.width = pw;
      canvas.height = ph;
    }
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, pw, ph);
    ctx.drawImage(base, 0, 0);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const hov = hoverRef.current;
    if (hov) {
      ctx.beginPath();
      ctx.strokeStyle = pal.ink;
      ctx.lineWidth = 1.6;
      ctx.arc(hov.sx, hov.sy, 7, 0, Math.PI * 2);
      ctx.stroke();
    }
  }, [size, pal]);

  renderBaseRef.current = renderBase;
  compositeRef.current = composite;

  useEffect(() => {
    renderBase();
    composite();
  }, [renderBase, composite]);

  // O(1) spatial grid hit-test with KEV > Nuclei > higher EPSS/CVSS priority tie-breaking
  const hitTest = useCallback(
    (sx: number, sy: number): { pt: CveMatrixPoint; sx: number; sy: number } | null => {
      const b = boundsRef.current;
      const { w, h } = size;
      const maxD = 11;
      const pw = Math.max(1, w - pad.left - pad.right);
      const ph = Math.max(1, h - pad.top - pad.bottom);
      const [dx, dy] = screenToData(sx, sy, b, w, h);
      const rx = (maxD / pw) * (b.xMax - b.xMin);
      const ry = (maxD / ph) * (b.yMax - b.yMin);
      const candidates = spatialGrid.queryWindow(dx, dy, rx, ry);

      let best: { pt: CveMatrixPoint; sx: number; sy: number; d: number; pri: number } | null = null;
      for (let i = 0; i < candidates.length; i++) {
        const { pt, x, y } = candidates[i].item;
        const [px, py] = dataToScreen(x, y, b, w, h);
        const d = Math.hypot(px - sx, py - sy);
        if (d > maxD) continue;
        const pri =
          (pt.kev ? 1_000_000 : 0) +
          (pt.has_check ? 100_000 : 0) +
          Math.round(pt.epss * 1000) +
          Math.round((pt.cvss ?? 0) * 10);
        if (!best) {
          best = { pt, sx: px, sy: py, d, pri };
        } else if (Math.abs(d - best.d) <= 4.0) {
          if (pri > best.pri || (pri === best.pri && d < best.d)) {
            best = { pt, sx: px, sy: py, d, pri };
          }
        } else if (d < best.d) {
          best = { pt, sx: px, sy: py, d, pri };
        }
      }
      return best ? { pt: best.pt, sx: best.sx, sy: best.sy } : null;
    },
    [spatialGrid, size, pad.left, pad.right, pad.top, pad.bottom, screenToData, dataToScreen],
  );

  // Drag pan + pinch zoom + click select
  const dragRef = useRef<{
    active: boolean;
    moved: boolean;
    startX: number;
    startY: number;
    orig: ViewBounds;
  }>({ active: false, moved: false, startX: 0, startY: 0, orig: { ...DEFAULT_BOUNDS_BASE } });

  const onPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0 && e.pointerType === "mouse") return;
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    e.currentTarget.setPointerCapture(e.pointerId);
    pointersRef.current.set(e.pointerId, { x: sx, y: sy });

    if (pointersRef.current.size === 2) {
      const pts = [...pointersRef.current.values()];
      pinchStartRef.current = {
        dist: Math.max(1, Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y)),
        bounds: { ...boundsRef.current },
        midX: (pts[0].x + pts[1].x) * 0.5,
        midY: (pts[0].y + pts[1].y) * 0.5,
      };
      dragRef.current.active = false;
      return;
    }

    dragRef.current = {
      active: true,
      moved: false,
      startX: sx,
      startY: sy,
      orig: { ...boundsRef.current },
    };
  };

  const onPointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;

    // Update HUD directly via DOM ref (zero React re-renders per mouse move!)
    if (coordTextRef.current) {
      const [dx, dy] = screenToData(sx, sy, boundsRef.current, size.w, size.h);
      const yr = Math.round(clamp(dx, yearRange.minYear, yearRange.maxYear));
      const epssPct = clamp(Math.pow(10, dy) * 100, 0.01, 100);
      coordTextRef.current.textContent = `YEAR ${yr} · EPSS ${epssPct >= 1 ? epssPct.toFixed(1) : epssPct.toFixed(2)}%`;
    }

    if (pointersRef.current.has(e.pointerId)) {
      pointersRef.current.set(e.pointerId, { x: sx, y: sy });
    }

    if (pointersRef.current.size === 2 && pinchStartRef.current) {
      const pts = [...pointersRef.current.values()];
      const dist = Math.max(1, Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y));
      const scale = dist / pinchStartRef.current.dist;
      const ob = pinchStartRef.current.bounds;
      const curMidX = (pts[0].x + pts[1].x) * 0.5;
      const curMidY = (pts[0].y + pts[1].y) * 0.5;
      const [anchorX, anchorY] = screenToData(
        pinchStartRef.current.midX,
        pinchStartRef.current.midY,
        ob,
        size.w,
        size.h,
      );
      const pw = Math.max(1, size.w - pad.left - pad.right);
      const ph = Math.max(1, size.h - pad.top - pad.bottom);
      const rx = clamp((curMidX - pad.left) / pw, 0, 1);
      const ry = clamp((pad.top + ph - curMidY) / ph, 0, 1);
      const newXSpan = clamp((ob.xMax - ob.xMin) / scale, 1.8, defaultBounds.xMax - defaultBounds.xMin);
      const newYSpan = clamp((ob.yMax - ob.yMin) / scale, 0.7, defaultBounds.yMax - defaultBounds.yMin);
      const xMin = clamp(anchorX - rx * newXSpan, defaultBounds.xMin, defaultBounds.xMax - newXSpan);
      const yMin = clamp(anchorY - ry * newYSpan, defaultBounds.yMin, defaultBounds.yMax - newYSpan);
      boundsRef.current = { xMin, xMax: xMin + newXSpan, yMin, yMax: yMin + newYSpan };
      reportZoom();
      renderBaseRef.current();
      compositeRef.current();
      return;
    }

    const dr = dragRef.current;
    if (dr.active) {
      const pxDx = sx - dr.startX;
      const pxDy = sy - dr.startY;
      if (Math.hypot(pxDx, pxDy) > 4) dr.moved = true;
      const pw = Math.max(1, size.w - pad.left - pad.right);
      const ph = Math.max(1, size.h - pad.top - pad.bottom);
      const xSpan = dr.orig.xMax - dr.orig.xMin;
      const ySpan = dr.orig.yMax - dr.orig.yMin;
      const shiftX = -(pxDx / pw) * xSpan;
      const shiftY = (pxDy / ph) * ySpan;
      const xMin = clamp(dr.orig.xMin + shiftX, defaultBounds.xMin, defaultBounds.xMax - xSpan);
      const yMin = clamp(dr.orig.yMin + shiftY, defaultBounds.yMin, defaultBounds.yMax - ySpan);
      boundsRef.current = { xMin, xMax: xMin + xSpan, yMin, yMax: yMin + ySpan };
      renderBaseRef.current();
      compositeRef.current();
      return;
    }

    pendingPointerRef.current = { sx, sy };
    if (!hoverRafRef.current) {
      hoverRafRef.current = requestAnimationFrame(() => {
        hoverRafRef.current = 0;
        const p = pendingPointerRef.current;
        if (!p) return;
        const next = hitTest(p.sx, p.sy);
        const prev = hoverRef.current;
        hoverRef.current = next;
        compositeRef.current();
        if (prev?.pt.id !== next?.pt.id) {
          setHover(next);
        }
      });
    }
  };

  const onPointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    pointersRef.current.delete(e.pointerId);
    if (pointersRef.current.size < 2) {
      pinchStartRef.current = null;
    }
    const wasMoved = dragRef.current.moved;
    const wasActive = dragRef.current.active;
    dragRef.current.active = false;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    if (wasActive && !wasMoved) {
      const hit = hitTest(sx, sy);
      if (hit) {
        onSelect({ kind: "cve", id: hit.pt.id, point: hit.pt });
      }
    }
  };

  const onCanvasKeyDown = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    const b = boundsRef.current;
    const xStep = (b.xMax - b.xMin) * 0.1;
    const yStep = (b.yMax - b.yMin) * 0.1;
    let changed = false;
    if (e.key === "ArrowLeft") {
      const xSpan = b.xMax - b.xMin;
      const xMin = clamp(b.xMin - xStep, defaultBounds.xMin, defaultBounds.xMax - xSpan);
      boundsRef.current = { ...b, xMin, xMax: xMin + xSpan };
      changed = true;
    } else if (e.key === "ArrowRight") {
      const xSpan = b.xMax - b.xMin;
      const xMin = clamp(b.xMin + xStep, defaultBounds.xMin, defaultBounds.xMax - xSpan);
      boundsRef.current = { ...b, xMin, xMax: xMin + xSpan };
      changed = true;
    } else if (e.key === "ArrowUp") {
      const ySpan = b.yMax - b.yMin;
      const yMin = clamp(b.yMin + yStep, defaultBounds.yMin, defaultBounds.yMax - ySpan);
      boundsRef.current = { ...b, yMin, yMax: yMin + ySpan };
      changed = true;
    } else if (e.key === "ArrowDown") {
      const ySpan = b.yMax - b.yMin;
      const yMin = clamp(b.yMin - yStep, defaultBounds.yMin, defaultBounds.yMax - ySpan);
      boundsRef.current = { ...b, yMin, yMax: yMin + ySpan };
      changed = true;
    }
    if (changed) {
      e.preventDefault();
      renderBaseRef.current();
      compositeRef.current();
    }
  };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      const [dx, dy] = screenToData(sx, sy, boundsRef.current, size.w, size.h);
      zoomAt(e.deltaY < 0 ? 1.25 : 1 / 1.25, dx, dy);
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, [size, screenToData, zoomAt]);

  const tipPos = useMemo(() => {
    if (!hover) return null;
    const tipW = 280;
    const tipH = 114;
    const left = hover.sx + 16 + tipW > size.w - 10 ? Math.max(10, hover.sx - tipW - 14) : hover.sx + 16;
    const top = hover.sy + 14 + tipH > size.h - 48 ? Math.max(10, hover.sy - tipH - 12) : hover.sy + 14;
    return { left, top };
  }, [hover, size]);

  return (
    <div ref={wrapRef} className={s.stage}>
      <canvas
        ref={canvasRef}
        tabIndex={tableView ? -1 : 0}
        aria-hidden={tableView}
        className={`${s.canvas} ${hover ? s.canvasPointer : ""}`}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={(e) => {
          pointersRef.current.delete(e.pointerId);
          dragRef.current.active = false;
        }}
        onPointerLeave={() => {
          hoverRef.current = null;
          setHover(null);
          compositeRef.current();
          if (coordTextRef.current) {
            coordTextRef.current.textContent = "Scroll to zoom · Click any CVE for Nuclei check";
          }
        }}
        onKeyDown={onCanvasKeyDown}
        aria-label="CVE Publication Year versus EPSS Exploitation Probability Risk Scatter Matrix"
      />

      <p className="srOnly" aria-live="polite">
        Showing {num(prepped.length)} CVEs plotted by publication year and EPSS risk.
      </p>

      {tableView && !loading && !error && (
        <div className={s.tableViewWrap} role="region" aria-label="CVE Risk Matrix Accessible Table">
          <div className={s.tableViewHead}>
            <span>
              <strong>{num(prepped.length)}</strong> matching CVEs (showing first{" "}
              {num(Math.min(tableLimit, prepped.length))})
            </span>
            <span>Click or press Enter on a CVE row to inspect Nuclei checks</span>
          </div>
          <table className={s.deckTable}>
            <thead>
              <tr>
                <th>CVE ID</th>
                <th>Title</th>
                <th>Year</th>
                <th>EPSS %</th>
                <th>CVSS</th>
                <th>KEV</th>
                <th>Nuclei</th>
                <th>Product</th>
              </tr>
            </thead>
            <tbody>
              {prepped.slice(0, tableLimit).map(({ pt }) => (
                <tr key={pt.id} onClick={() => onSelect({ kind: "cve", id: pt.id, point: pt })}>
                  <td className="mono">
                    <button
                      type="button"
                      className={s.deckTableBtn}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelect({ kind: "cve", id: pt.id, point: pt });
                      }}
                    >
                      {pt.id}
                    </button>
                  </td>
                  <td>{pt.name || pt.id}</td>
                  <td className="mono">{pt.year}</td>
                  <td className="mono">{(pt.epss * 100).toFixed(2)}%</td>
                  <td className="mono">{pt.cvss != null ? pt.cvss.toFixed(1) : "-"}</td>
                  <td className="mono" style={{ color: pt.kev ? "var(--kev)" : "var(--dim)" }}>
                    {pt.kev ? "YES" : "no"}
                  </td>
                  <td className="mono" style={{ color: pt.has_check ? "var(--local)" : "var(--dim)" }}>
                    {pt.has_check ? "READY" : "manual"}
                  </td>
                  <td>{pt.product.replace(/_/g, " ") || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {prepped.length > tableLimit && (
            <button
              type="button"
              className={s.tableMoreBtn}
              onClick={() => setTableLimit((n) => n + 120)}
            >
              Show 120 more ({num(prepped.length - tableLimit)} remaining)
            </button>
          )}
        </div>
      )}

      {loading && (
        <div className={s.lensCenterMsg} role="status" aria-live="polite">
          <strong>Loading CVE × EPSS Risk Scatter Matrix...</strong>
        </div>
      )}

      {!loading && error && (
        <div className={`${s.lensCenterMsg} ${s.lensCenterMsgInteractive}`} role="alert">
          <strong style={{ color: "var(--kev)" }}>CVE Matrix Error</strong>
          <span>{error}</span>
          {onRetry && (
            <button type="button" className={s.retryBtn} onClick={onRetry}>
              Retry
            </button>
          )}
        </div>
      )}

      {!tableView && hover && tipPos && (
        <div className={s.tooltip} style={{ left: tipPos.left, top: tipPos.top }}>
          <div className={s.tipTop}>
            <span className={s.tipBadge}>
              <span
                className={s.sevDot}
                style={{
                  background: hover.pt.kev
                    ? "var(--kev)"
                    : hover.pt.has_check
                      ? "var(--signal)"
                      : "var(--dim)",
                }}
              />
              {hover.pt.id}
            </span>
            <span>
              {hover.pt.kev ? "CISA KEV" : hover.pt.has_check ? "NUCLEI READY" : String(hover.pt.year)}
            </span>
          </div>
          <div className={s.tipTitle}>{hover.pt.name || hover.pt.id}</div>
          <div className={s.tipMeta}>
            <span>
              EPSS <b>{(hover.pt.epss * 100).toFixed(2)}%</b>
            </span>
            {hover.pt.cvss != null && (
              <span>
                CVSS <strong>{hover.pt.cvss.toFixed(1)}</strong>
              </span>
            )}
            {hover.pt.product && <span>{hover.pt.product.replace(/_/g, " ")}</span>}
          </div>
        </div>
      )}

      {!tableView && (
        <div className={s.legendHud}>
          <span className={s.legendItem}>
            <span
              className={s.sevDot}
              style={{
                background: "var(--kev)",
                boxShadow: "0 0 0 2px rgba(var(--kev-rgb), 0.3)",
              }}
            />
            KEV + Nuclei
          </span>
          <span className={s.legendItem}>
            <span className={s.ringMark} />
            KEV (Manual)
          </span>
          <span className={s.legendItem}>
            <span className={s.sevDot} style={{ background: "var(--signal)" }} />
            Nuclei Ready
          </span>
          <span className={s.legendItem}>
            <span className={s.sevDot} style={{ background: "var(--dim)" }} />
            Other CVE ({num(data?.total ?? 0)})
          </span>
        </div>
      )}

      {!tableView && (
        <div className={s.coordHud}>
          <span ref={coordTextRef}>Scroll to zoom · Click any CVE for Nuclei check</span>
        </div>
      )}
    </div>
  );
}
