import { useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";
import { num } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import type { CveMatrixPoint, CveMatrixResponse, DeckSelection } from "@/lib/types";
import type { ZoomHandle } from "./SemanticMapLens";
import { clamp, getOpticalCanvasColors, hexToRgba } from "./palette";
import s from "./deck.module.css";

type ViewBounds = {
  xMin: number;
  xMax: number;
  yMin: number; // log10(epss), e.g. -4 (0.01%) to 0 (100%)
  yMax: number;
};

const DEFAULT_BOUNDS: ViewBounds = {
  xMin: 1998.5,
  xMax: 2026.8,
  yMin: -3.05,
  yMax: 0.12,
};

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
  selection,
  zoomRef,
  onZoomChange,
  onVisibleCount,
  onSelect,
}: {
  data: CveMatrixResponse | null;
  loading: boolean;
  error: string | null;
  kevOnly: boolean;
  nucleiOnly: boolean;
  highEpssOnly: boolean;
  searchQuery: string;
  selection: DeckSelection;
  zoomRef: RefObject<ZoomHandle | null>;
  onZoomChange: (pct: number) => void;
  onVisibleCount: (visible: number, total: number) => void;
  onSelect: (sel: DeckSelection) => void;
}) {
  const { theme } = useTheme();
  const pal = useMemo(() => getOpticalCanvasColors(theme), [theme]);
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 1000, h: 680 });
  const [hover, setHover] = useState<{ pt: CveMatrixPoint; sx: number; sy: number } | null>(null);
  const [cursorInfo, setCursorInfo] = useState<{ year: number; epssPct: number } | null>(null);

  const boundsRef = useRef<ViewBounds>({ ...DEFAULT_BOUNDS });
  const drawRef = useRef<() => void>(() => {});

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

  // Precompute deterministic jittered coordinates for all points
  const prepped = useMemo(() => {
    if (!data?.points.length) return [];
    const q = searchQuery.trim().toLowerCase();
    const out: { pt: CveMatrixPoint; x: number; y: number }[] = [];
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
        x: clamp(pt.year, 1999, 2026) + deterministicJitter(pt.id),
        y: epssToLogY(pt.epss),
      });
    }
    return out;
  }, [data, kevOnly, nucleiOnly, highEpssOnly, searchQuery]);

  useEffect(() => {
    onVisibleCount(prepped.length, data?.points.length ?? 0);
  }, [prepped.length, data?.points.length, onVisibleCount]);

  // Plot padding inside canvas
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
    const defSpan = DEFAULT_BOUNDS.xMax - DEFAULT_BOUNDS.xMin;
    onZoomChange(Math.round((defSpan / Math.max(0.5, curSpan)) * 100));
  }, [onZoomChange]);

  const zoomAt = useCallback(
    (factor: number, cxData?: number, cyData?: number) => {
      const b = boundsRef.current;
      const midX = cxData ?? (b.xMin + b.xMax) * 0.5;
      const midY = cyData ?? (b.yMin + b.yMax) * 0.5;
      const defXSpan = DEFAULT_BOUNDS.xMax - DEFAULT_BOUNDS.xMin;
      const defYSpan = DEFAULT_BOUNDS.yMax - DEFAULT_BOUNDS.yMin;
      const newXSpan = clamp((b.xMax - b.xMin) / factor, 1.8, defXSpan);
      const newYSpan = clamp((b.yMax - b.yMin) / factor, 0.7, defYSpan);
      const rx = (midX - b.xMin) / (b.xMax - b.xMin);
      const ry = (midY - b.yMin) / (b.yMax - b.yMin);
      let xMin = midX - rx * newXSpan;
      let xMax = xMin + newXSpan;
      let yMin = midY - ry * newYSpan;
      let yMax = yMin + newYSpan;
      if (xMin < DEFAULT_BOUNDS.xMin) {
        xMin = DEFAULT_BOUNDS.xMin;
        xMax = xMin + newXSpan;
      }
      if (xMax > DEFAULT_BOUNDS.xMax) {
        xMax = DEFAULT_BOUNDS.xMax;
        xMin = xMax - newXSpan;
      }
      if (yMin < DEFAULT_BOUNDS.yMin) {
        yMin = DEFAULT_BOUNDS.yMin;
        yMax = yMin + newYSpan;
      }
      if (yMax > DEFAULT_BOUNDS.yMax) {
        yMax = DEFAULT_BOUNDS.yMax;
        yMin = yMax - newYSpan;
      }
      boundsRef.current = { xMin, xMax, yMin, yMax };
      reportZoom();
      drawRef.current();
    },
    [reportZoom],
  );

  useImperativeHandle(
    zoomRef,
    () => ({
      zoomIn: () => zoomAt(1.4),
      zoomOut: () => zoomAt(1 / 1.4),
      reset: () => {
        boundsRef.current = { ...DEFAULT_BOUNDS };
        reportZoom();
        drawRef.current();
      },
    }),
    [zoomAt, reportZoom],
  );

  const draw = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const { w, h } = size;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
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

    // Crisp Axis Frame
    ctx.strokeStyle = pal.lineHi;
    ctx.lineWidth = 1;
    ctx.strokeRect(pad.left, pad.top, plotW, plotH);

    // 4. Plot CVE Scatter Points (Clip inside plot frame, draw non-KEV first, Nuclei second, KEV on top!)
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

    // Layer B: Ready Nuclei Checks (Non-KEV) -> Solid Vermilion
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

    // Layer C: CISA KEV Exploited in the Wild -> Crimson (filled if Nuclei check, hollow ring if manual)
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

    // 5. Optical Reticle Lock on Selected CVE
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

    // Hover highlight ring
    if (hover) {
      ctx.beginPath();
      ctx.strokeStyle = pal.ink;
      ctx.lineWidth = 1.6;
      ctx.arc(hover.sx, hover.sy, 7, 0, Math.PI * 2);
      ctx.stroke();
    }

    ctx.restore();
  }, [size, prepped, selection, hover, pad.left, pad.right, pad.top, pad.bottom, dataToScreen, pal]);

  drawRef.current = draw;
  useEffect(() => {
    draw();
  }, [draw]);

  const hitTest = useCallback(
    (sx: number, sy: number): { pt: CveMatrixPoint; sx: number; sy: number } | null => {
      const b = boundsRef.current;
      const { w, h } = size;
      let best: { pt: CveMatrixPoint; sx: number; sy: number; score: number } | null = null;
      const maxD = 11;
      for (let i = 0; i < prepped.length; i++) {
        const { pt, x, y } = prepped[i];
        const [px, py] = dataToScreen(x, y, b, w, h);
        const d = Math.hypot(px - sx, py - sy);
        if (d <= maxD) {
          // Slightly favor KEV and Nuclei points on tie
          const score = d - (pt.kev ? 2.2 : pt.has_check ? 1 : 0);
          if (!best || score < best.score) {
            best = { pt, sx: px, sy: py, score };
          }
        }
      }
      return best ? { pt: best.pt, sx: best.sx, sy: best.sy } : null;
    },
    [prepped, size, dataToScreen],
  );

  // Drag pan + click select
  const dragRef = useRef<{
    active: boolean;
    moved: boolean;
    startX: number;
    startY: number;
    orig: ViewBounds;
  }>({ active: false, moved: false, startX: 0, startY: 0, orig: { ...DEFAULT_BOUNDS } });

  const onPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      active: true,
      moved: false,
      startX: e.clientX - rect.left,
      startY: e.clientY - rect.top,
      orig: { ...boundsRef.current },
    };
  };

  const onPointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const [dx, dy] = screenToData(sx, sy, boundsRef.current, size.w, size.h);
    setCursorInfo({
      year: Math.round(clamp(dx, 1999, 2026)),
      epssPct: clamp(Math.pow(10, dy) * 100, 0.01, 100),
    });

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
      const xMin = clamp(dr.orig.xMin + shiftX, DEFAULT_BOUNDS.xMin, DEFAULT_BOUNDS.xMax - xSpan);
      const yMin = clamp(dr.orig.yMin + shiftY, DEFAULT_BOUNDS.yMin, DEFAULT_BOUNDS.yMax - ySpan);
      boundsRef.current = { xMin, xMax: xMin + xSpan, yMin, yMax: yMin + ySpan };
      draw();
      return;
    }

    setHover(hitTest(sx, sy));
  };

  const onPointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const wasMoved = dragRef.current.moved;
    dragRef.current.active = false;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    if (!wasMoved) {
      const hit = hitTest(sx, sy);
      if (hit) {
        onSelect({ kind: "cve", id: hit.pt.id, point: hit.pt });
      }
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
        className={`${s.canvas} ${hover ? s.canvasPointer : ""}`}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => {
          setHover(null);
          setCursorInfo(null);
        }}
        aria-label="CVE Publication Year versus EPSS Exploitation Probability Risk Scatter Matrix"
      />

      {loading && (
        <div className={s.lensCenterMsg}>
          <strong>Loading CVE × EPSS Risk Scatter Matrix...</strong>
        </div>
      )}

      {!loading && error && (
        <div className={s.lensCenterMsg}>
          <strong style={{ color: "var(--kev)" }}>CVE Matrix Error</strong>
          <span>{error}</span>
        </div>
      )}

      {hover && tipPos && (
        <div className={s.tooltip} style={{ left: tipPos.left, top: tipPos.top }}>
          <div className={s.tipTop}>
            <span className={s.tipBadge}>
              <span
                className={s.sevDot}
                style={{ background: hover.pt.kev ? "#FF3B30" : hover.pt.has_check ? "#FF622E" : "#918A77" }}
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

      <div className={s.legendHud}>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "#FF3B30", boxShadow: "0 0 0 2px rgba(255,59,48,0.3)" }} />
          KEV + Nuclei
        </span>
        <span className={s.legendItem}>
          <span className={s.ringMark} />
          KEV (Manual)
        </span>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "#FF622E" }} />
          Nuclei Ready
        </span>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "#918A77" }} />
          Other CVE ({num(data?.total ?? 0)})
        </span>
      </div>

      <div className={s.coordHud}>
        <span>
          {cursorInfo
            ? `YEAR ${cursorInfo.year} · EPSS ${cursorInfo.epssPct >= 1 ? cursorInfo.epssPct.toFixed(1) : cursorInfo.epssPct.toFixed(2)}%`
            : "Scroll to zoom · Click any CVE for Nuclei check"}
        </span>
      </div>
    </div>
  );
}
