import { useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";
import { money, num } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import type {
  DeckSelection,
  SemanticCluster,
  SemanticMapPoint,
  SemanticMapResponse,
  SemanticNeighborsResponse,
} from "@/lib/types";
import {
  SEV_LABELS,
  bountyColor,
  clamp,
  classColor,
  classShort,
  getOpticalCanvasColors,
  hexToRgba,
  sevColor,
  sourceColor,
} from "./palette";
import s from "./deck.module.css";

export type SemanticColorMode = "class" | "severity" | "bounty" | "corpus";

export type ZoomHandle = {
  zoomIn: () => void;
  zoomOut: () => void;
  reset: () => void;
};

type Cam = { x: number; y: number; z: number };

type HoverInfo = {
  pt: SemanticMapPoint | null;
  cluster: SemanticCluster | null;
  sx: number;
  sy: number;
};

type PlacedBeacon = {
  cluster: SemanticCluster;
  cx: number;
  cy: number;
  bx: number;
  by: number;
  bw: number;
  bh: number;
  label: string;
};

export default function SemanticMapLens({
  data,
  loading,
  error,
  colorMode,
  showLateral,
  showKev,
  showLabels,
  minSeverity,
  paidOnly,
  classFilter,
  programFilter,
  selection,
  neighborsData,
  zoomRef,
  onZoomChange,
  onVisibleCount,
  onSelect,
  onClearClassFilter,
}: {
  data: SemanticMapResponse | null;
  loading: boolean;
  error: string | null;
  colorMode: SemanticColorMode;
  showLateral: boolean;
  showKev: boolean;
  showLabels: boolean;
  minSeverity: number;
  paidOnly: boolean;
  classFilter: string | null;
  programFilter: string | null;
  selection: DeckSelection;
  neighborsData: SemanticNeighborsResponse | null;
  zoomRef: RefObject<ZoomHandle | null>;
  onZoomChange: (pct: number) => void;
  onVisibleCount: (visible: number, total: number) => void;
  onSelect: (sel: DeckSelection) => void;
  onClearClassFilter: () => void;
}) {
  const { theme } = useTheme();
  const pal = useMemo(() => getOpticalCanvasColors(theme), [theme]);
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 1000, h: 680 });
  const [hover, setHover] = useState<HoverInfo | null>(null);
  const [cursorData, setCursorData] = useState<{ x: number; y: number } | null>(null);

  // Camera state: current + animated target (in normalized [-1, 1] world coords)
  const camRef = useRef<Cam>({ x: 0, y: 0, z: 1 });
  const targetCamRef = useRef<Cam>({ x: 0, y: 0, z: 1 });
  const rafRef = useRef<number>(0);
  const drawRef = useRef<() => void>(() => {});
  const beaconsRef = useRef<PlacedBeacon[]>([]);

  // Observe container resize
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

  // Filter visible points
  const filteredPoints = useMemo(() => {
    if (!data?.points.length) return [];
    const progLower = programFilter?.trim().toLowerCase() || "";
    const clsUpper = classFilter?.toUpperCase() || null;
    const out: SemanticMapPoint[] = [];
    for (let i = 0; i < data.points.length; i++) {
      const pt = data.points[i];
      if (pt.kind === 1 && !showLateral) continue;
      if (pt.kind === 2 && !showKev) continue;
      if (pt.kind === 0) {
        if (minSeverity > 0 && pt.sevIdx < minSeverity) continue;
        if (paidOnly && pt.bounty <= 0) continue;
        if (clsUpper && pt.clsId.toUpperCase() !== clsUpper) continue;
        if (progLower && !pt.prog.toLowerCase().includes(progLower)) continue;
      } else if (clsUpper && pt.clsId && pt.clsId.toUpperCase() !== clsUpper) {
        continue;
      }
      out.push(pt);
    }
    return out;
  }, [data, showLateral, showKev, minSeverity, paidOnly, classFilter, programFilter]);

  useEffect(() => {
    onVisibleCount(filteredPoints.length, data?.points.length ?? 0);
  }, [filteredPoints.length, data?.points.length, onVisibleCount]);

  // Quick report id -> point lookup for starburst coordinates
  const pointByReportId = useMemo(() => {
    const map = new Map<number, SemanticMapPoint>();
    if (!data?.points) return map;
    for (const pt of data.points) {
      if (pt.kind === 0 && typeof pt.id === "number") {
        map.set(pt.id, pt);
      }
    }
    return map;
  }, [data]);

  const scheduleAnim = useCallback(() => {
    if (rafRef.current) return;
    const step = () => {
      const cur = camRef.current;
      const tgt = targetCamRef.current;
      const dx = tgt.x - cur.x;
      const dy = tgt.y - cur.y;
      const dz = tgt.z - cur.z;
      if (Math.abs(dx) < 0.0005 && Math.abs(dy) < 0.0005 && Math.abs(dz) < 0.001) {
        cur.x = tgt.x;
        cur.y = tgt.y;
        cur.z = tgt.z;
        rafRef.current = 0;
        drawRef.current();
        onZoomChange(Math.round(cur.z * 100));
        return;
      }
      cur.x += dx * 0.18;
      cur.y += dy * 0.18;
      cur.z += dz * 0.18;
      drawRef.current();
      onZoomChange(Math.round(cur.z * 100));
      rafRef.current = requestAnimationFrame(step);
    };
    rafRef.current = requestAnimationFrame(step);
  }, [onZoomChange]);

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  // Expose imperative zoom controls for header strip
  useImperativeHandle(
    zoomRef,
    () => ({
      zoomIn: () => {
        targetCamRef.current = {
          ...targetCamRef.current,
          z: clamp(targetCamRef.current.z * 1.45, 0.65, 18),
        };
        scheduleAnim();
      },
      zoomOut: () => {
        targetCamRef.current = {
          ...targetCamRef.current,
          z: clamp(targetCamRef.current.z / 1.45, 0.65, 18),
        };
        scheduleAnim();
      },
      reset: () => {
        targetCamRef.current = { x: 0, y: 0, z: 1 };
        scheduleAnim();
      },
    }),
    [scheduleAnim],
  );

  // Smooth zoom when user selects a cluster or a report with known coords
  useEffect(() => {
    if (!selection || !data) return;
    if (selection.kind === "class") {
      const cl = data.clusters.find((c) => c.id.toUpperCase() === selection.id.toUpperCase());
      if (cl) {
        targetCamRef.current = { x: cl.x, y: cl.y, z: Math.max(targetCamRef.current.z, 2.35) };
        scheduleAnim();
      }
    } else if (selection.kind === "report") {
      const pt = pointByReportId.get(selection.id);
      const wx = selection.x ?? pt?.x;
      const wy = selection.y ?? pt?.y;
      if (typeof wx === "number" && typeof wy === "number" && Number.isFinite(wx) && Number.isFinite(wy)) {
        // Gently bring selected point into view if off-center or zoomed out
        const cur = targetCamRef.current;
        const dist = Math.hypot(wx - cur.x, wy - cur.y);
        if (dist > 0.45 / cur.z || cur.z < 1.8) {
          targetCamRef.current = { x: wx, y: wy, z: clamp(Math.max(cur.z, 2.5), 1.8, 12) };
          scheduleAnim();
        }
      }
    }
  }, [selection, data, pointByReportId, scheduleAnim]);

  // Coordinate conversions: gently adapt X/Y aspect so wide viewports fill the instrument stage cleanly
  const scaleXY = useCallback((w: number, h: number): [number, number] => {
    const sy = Math.max(120, (h - 96) * 0.45);
    const sx = clamp((w - 110) * 0.44, sy, sy * 1.48);
    return [sx, sy];
  }, []);

  const worldToScreen = useCallback(
    (wx: number, wy: number, cam: Cam, w: number, h: number): [number, number] => {
      const [sx0, sy0] = scaleXY(w, h);
      return [w * 0.5 + (wx - cam.x) * sx0 * cam.z, h * 0.5 - (wy - cam.y) * sy0 * cam.z];
    },
    [scaleXY],
  );

  const screenToWorld = useCallback(
    (sx: number, sy: number, cam: Cam, w: number, h: number): [number, number] => {
      const [sx0, sy0] = scaleXY(w, h);
      return [cam.x + (sx - w * 0.5) / (sx0 * cam.z), cam.y - (sy - h * 0.5) / (sy0 * cam.z)];
    },
    [scaleXY],
  );

  // Main high-DPI canvas draw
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

    const cam = camRef.current;

    // 1. Engineered Coordinate Graticule Grid
    const gridSteps = [-1, -0.75, -0.5, -0.25, 0, 0.25, 0.5, 0.75, 1];
    ctx.save();
    ctx.font = '500 10px "Recursive", ui-monospace, monospace';
    ctx.fillStyle = pal.gridText;

    for (const g of gridSteps) {
      const [gx] = worldToScreen(g, 0, cam, w, h);
      const [, gy] = worldToScreen(0, g, cam, w, h);
      const isAxis = g === 0;

      if (gx >= 0 && gx <= w) {
        ctx.beginPath();
        ctx.strokeStyle = isAxis ? pal.gridAxis : pal.gridLine;
        ctx.lineWidth = isAxis ? 1 : 0.75;
        if (!isAxis) ctx.setLineDash([2, 5]);
        else ctx.setLineDash([]);
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, h);
        ctx.stroke();
        if (Math.abs(g) <= 0.75 && g !== 0 && gx > 165) {
          ctx.fillText(g > 0 ? `+${g.toFixed(2)}` : g.toFixed(2), gx + 4, 14);
        }
      }

      if (gy >= 0 && gy <= h) {
        ctx.beginPath();
        ctx.strokeStyle = isAxis ? pal.gridAxis : pal.gridLine;
        ctx.lineWidth = isAxis ? 1 : 0.75;
        if (!isAxis) ctx.setLineDash([2, 5]);
        else ctx.setLineDash([]);
        ctx.moveTo(0, gy);
        ctx.lineTo(w, gy);
        ctx.stroke();
        if (Math.abs(g) <= 0.75 && g !== 0) {
          ctx.fillText(g > 0 ? `+${g.toFixed(2)}` : g.toFixed(2), 8, gy - 4);
        }
      }
    }
    ctx.setLineDash([]);

    // Origin optical calibration ring
    const [ox, oy] = worldToScreen(0, 0, cam, w, h);
    if (ox > -80 && ox < w + 80 && oy > -80 && oy < h + 80) {
      ctx.beginPath();
      ctx.strokeStyle = pal.ringStroke;
      ctx.lineWidth = 1;
      ctx.arc(ox, oy, 16, 0, Math.PI * 2);
      ctx.stroke();
    }

    // Axis variance headers (placed clear of Y-tick labels at x=8..44)
    if (data?.meta) {
      const [v1, v2] = data.meta.variance_explained;
      ctx.fillStyle = pal.gridText;
      ctx.textAlign = "right";
      ctx.fillText(`PC1 (${(v1 * 100).toFixed(1)}% var) ->`, w - 16, h - 54);
      ctx.textAlign = "left";
      ctx.fillText(`^ PC2 (${(v2 * 100).toFixed(1)}% var)`, 56, 16);
    }
    ctx.restore();

    // Determine starburst active state
    const selReportId = selection?.kind === "report" ? selection.id : null;
    const starburstActive = selReportId !== null;
    const neighborIds = new Set<number>();
    if (starburstActive && neighborsData?.report_id === selReportId) {
      for (const n of neighborsData.neighbors) neighborIds.add(n.id);
    }

    const ptRadius = clamp(1.35 + Math.log2(Math.max(1, cam.z)) * 0.65, 1.35, 4.4);

    // 2. Render H1 Report Nebula (kind === 0)
    const baseAlpha = starburstActive
      ? theme === "light"
        ? 0.22
        : 0.16
      : clamp((theme === "light" ? 0.72 : 0.62) + (cam.z - 1) * 0.08, 0.62, 0.94);
    for (let i = 0; i < filteredPoints.length; i++) {
      const pt = filteredPoints[i];
      if (pt.kind !== 0) continue;
      const [sx, sy] = worldToScreen(pt.x, pt.y, cam, w, h);
      if (sx < -8 || sx > w + 8 || sy < -8 || sy > h + 8) continue;

      let fill = pal.inkSoft;
      if (colorMode === "class") fill = classColor(pt.clsId, theme);
      else if (colorMode === "severity") fill = sevColor(pt.sevIdx, theme);
      else if (colorMode === "bounty") fill = bountyColor(pt.bounty, theme);
      else fill = sourceColor(pt.src, 0, theme);

      const isNeighbor = typeof pt.id === "number" && neighborIds.has(pt.id);
      const isSelected = typeof pt.id === "number" && pt.id === selReportId;
      ctx.globalAlpha = isSelected || isNeighbor ? 1 : baseAlpha;
      ctx.fillStyle = fill;

      if (ptRadius <= 1.85 && !isNeighbor && !isSelected) {
        const d = ptRadius * 1.85;
        ctx.fillRect(sx - ptRadius, sy - ptRadius, d, d);
      } else {
        ctx.beginPath();
        ctx.arc(sx, sy, isSelected ? ptRadius + 2.4 : isNeighbor ? ptRadius + 1.5 : ptRadius, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    // 3. Render Lateral Corpora Diamonds (kind === 1)
    if (showLateral) {
      const dr = clamp(3.6 + Math.log2(Math.max(1, cam.z)) * 0.65, 3.6, 6.5);
      ctx.globalAlpha = starburstActive ? 0.35 : 0.92;
      ctx.lineWidth = 1;
      ctx.strokeStyle = pal.bg;
      for (let i = 0; i < filteredPoints.length; i++) {
        const pt = filteredPoints[i];
        if (pt.kind !== 1) continue;
        const [sx, sy] = worldToScreen(pt.x, pt.y, cam, w, h);
        if (sx < -10 || sx > w + 10 || sy < -10 || sy > h + 10) continue;
        ctx.fillStyle = colorMode === "class" ? classColor(pt.clsId, theme) : sourceColor(pt.src, 1, theme);
        ctx.beginPath();
        ctx.moveTo(sx, sy - dr);
        ctx.lineTo(sx + dr, sy);
        ctx.lineTo(sx, sy + dr);
        ctx.lineTo(sx - dr, sy);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
      }
    }

    // 4. Render CISA KEV CVE Crimson Rings (kind === 2) - crisp & translucent at 1x so underlying nebula stays legible
    if (showKev) {
      const kr = clamp(2.1 + Math.log2(Math.max(1, cam.z)) * 0.85, 2.1, 5.4);
      ctx.globalAlpha = starburstActive ? 0.3 : clamp(0.68 + (cam.z - 1) * 0.14, 0.68, 0.95);
      for (let i = 0; i < filteredPoints.length; i++) {
        const pt = filteredPoints[i];
        if (pt.kind !== 2) continue;
        const [sx, sy] = worldToScreen(pt.x, pt.y, cam, w, h);
        if (sx < -10 || sx > w + 10 || sy < -10 || sy > h + 10) continue;
        ctx.beginPath();
        ctx.fillStyle = pal.kevFill;
        ctx.strokeStyle = pal.kev;
        ctx.lineWidth = cam.z >= 2 ? 1.45 : 1.15;
        ctx.arc(sx, sy, kr, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
    }

    ctx.globalAlpha = 1;

    // 5. Render Optical Starburst for Selected Report + Semantic Neighbors + Cross-Domain Lateral Vectors
    const starburstAvoidRects: { x: number; y: number; w: number; h: number }[] = [];
    if (selReportId !== null) {
      const centerPt = pointByReportId.get(selReportId);
      const selX = selection?.kind === "report" ? selection.x : undefined;
      const selY = selection?.kind === "report" ? selection.y : undefined;
      const cxWorld =
        typeof neighborsData?.center?.x === "number"
          ? neighborsData.center.x
          : centerPt?.x ?? selX;
      const cyWorld =
        typeof neighborsData?.center?.y === "number"
          ? neighborsData.center.y
          : centerPt?.y ?? selY;

      if (typeof cxWorld === "number" && typeof cyWorld === "number") {
        const [sx0, sy0] = worldToScreen(cxWorld, cyWorld, cam, w, h);

        if (neighborsData && neighborsData.report_id === selReportId) {
          // Emerald dashed rays to cross-domain lateral matches with 2D PCA coordinates
          for (let j = 0; j < neighborsData.lateral.length; j++) {
            const lat = neighborsData.lateral[j];
            if (typeof lat.x !== "number" || typeof lat.y !== "number") continue;
            const [lx, ly] = worldToScreen(lat.x, lat.y, cam, w, h);
            ctx.save();
            ctx.setLineDash([3, 3]);
            ctx.beginPath();
            ctx.strokeStyle = hexToRgba(pal.local, 0.62);
            ctx.lineWidth = 1.25;
            ctx.moveTo(sx0, sy0);
            ctx.lineTo(lx, ly);
            ctx.stroke();
            ctx.setLineDash([]);
            // Emerald diamond target
            ctx.fillStyle = pal.local;
            ctx.strokeStyle = pal.bg;
            ctx.lineWidth = 1.2;
            ctx.beginPath();
            ctx.moveTo(lx, ly - 5);
            ctx.lineTo(lx + 5, ly);
            ctx.lineTo(lx, ly + 5);
            ctx.lineTo(lx - 5, ly);
            ctx.closePath();
            ctx.fill();
            ctx.stroke();
            ctx.restore();
          }

          const drawnBadges: { x: number; y: number }[] = [];
          for (let i = 0; i < neighborsData.neighbors.length; i++) {
            const nb = neighborsData.neighbors[i];
            const nbPt = pointByReportId.get(nb.id);
            const nxW = typeof nb.x === "number" ? nb.x : nbPt?.x;
            const nyW = typeof nb.y === "number" ? nb.y : nbPt?.y;
            if (typeof nxW !== "number" || typeof nyW !== "number") continue;
            const [sx1, sy1] = worldToScreen(nxW, nyW, cam, w, h);

            // Subtle quadratic curve perpendicular to ray
            const mx = (sx0 + sx1) * 0.5;
            const my = (sy0 + sy1) * 0.5;
            const dx = sx1 - sx0;
            const dy = sy1 - sy0;
            const len = Math.hypot(dx, dy) || 1;
            const bend = Math.min(34, len * 0.14) * (i % 2 === 0 ? 1 : -1);
            const cpx = mx - (dy / len) * bend;
            const cpy = my + (dx / len) * bend;

            const strength = clamp((nb.similarity - 0.35) / 0.65, 0.25, 1);

            // Outer glow ray
            ctx.beginPath();
            ctx.strokeStyle = hexToRgba(pal.signal, 0.24 * strength);
            ctx.lineWidth = 4.2;
            ctx.moveTo(sx0, sy0);
            ctx.quadraticCurveTo(cpx, cpy, sx1, sy1);
            ctx.stroke();

            // Crisp core vector
            ctx.beginPath();
            ctx.strokeStyle = i < 3 ? pal.signal : pal.local;
            ctx.lineWidth = i < 3 ? 1.6 : 1.15;
            ctx.moveTo(sx0, sy0);
            ctx.quadraticCurveTo(cpx, cpy, sx1, sy1);
            ctx.stroke();

            // Neighbor target lock dot
            ctx.beginPath();
            ctx.fillStyle = i < 3 ? pal.signal : pal.local;
            ctx.strokeStyle = pal.bg;
            ctx.lineWidth = 1.5;
            ctx.arc(sx1, sy1, 4.6, 0, Math.PI * 2);
            ctx.fill();
            ctx.stroke();

            // Cosine similarity pill on top 5 neighbors (collision guarded)
            if (i < 5 && sx1 > 34 && sx1 < w - 34 && sy1 > 24 && sy1 < h - 54) {
              const tooClose = drawnBadges.some((b) => Math.hypot(b.x - sx1, b.y - sy1) < 36);
              if (!tooClose) {
                drawnBadges.push({ x: sx1, y: sy1 });
                const tag = `#${nb.id} · ${nb.similarity.toFixed(2)}`;
                ctx.font = '600 9.5px "Recursive", ui-monospace, monospace';
                const tw = ctx.measureText(tag).width + 10;
                const bx = clamp(sx1 + 11, 8, w - tw - 8);
                const by = clamp(sy1 - 12, 8, h - 56);
                ctx.fillStyle = pal.badgeBg;
                ctx.strokeStyle = i < 3 ? hexToRgba(pal.signal, 0.65) : hexToRgba(pal.local, 0.55);
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.roundRect(bx, by, tw, 17, 3);
                ctx.fill();
                ctx.stroke();
                ctx.fillStyle = pal.ink;
                ctx.textBaseline = "middle";
                ctx.fillText(tag, bx + 5, by + 8.8);
                starburstAvoidRects.push({ x: bx - 4, y: by - 4, w: tw + 8, h: 25 });
              }
            }
          }
        }

        // Boresight optical reticle lock on selected report
        starburstAvoidRects.push({ x: sx0 - 24, y: sy0 - 24, w: 48, h: 48 });
        ctx.save();
        ctx.translate(sx0, sy0);
        ctx.beginPath();
        ctx.fillStyle = hexToRgba(pal.signal, 0.16);
        ctx.arc(0, 0, 17, 0, Math.PI * 2);
        ctx.fill();
        ctx.beginPath();
        ctx.strokeStyle = pal.signal;
        ctx.lineWidth = 1.5;
        ctx.arc(0, 0, 12, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.strokeStyle = pal.ink;
        ctx.lineWidth = 1.25;
        ctx.moveTo(0, -18);
        ctx.lineTo(0, -8);
        ctx.moveTo(0, 8);
        ctx.lineTo(0, 18);
        ctx.moveTo(-18, 0);
        ctx.lineTo(-8, 0);
        ctx.moveTo(8, 0);
        ctx.lineTo(18, 0);
        ctx.stroke();
        ctx.beginPath();
        ctx.fillStyle = pal.signal;
        ctx.arc(0, 0, 3.8, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }
    }

    // 6. Collision-Resolved Non-Overlapping Cluster Centroid Beacons
    const placed: PlacedBeacon[] = [];
    if (showLabels && data?.clusters.length) {
      const sorted = [...data.clusters]
        .filter((c) => c.count > 0 && (!classFilter || c.id.toUpperCase() === classFilter.toUpperCase()))
        .sort((a, b) => b.count - a.count);

      ctx.font = '600 10.5px "Recursive", ui-monospace, monospace';
      const padX = 8;
      const bh = 21;
      const minX = 14;
      const maxX = w - 14;
      const minY = 14;
      const maxY = h - 56;

      for (const cl of sorted) {
        const [cx, cy] = worldToScreen(cl.x, cl.y, cam, w, h);
        if (cx < -40 || cx > w + 40 || cy < -40 || cy > h + 40) continue;

        const label =
          cam.z >= 2.2
            ? `${classShort(cl.id)} · ${cl.name.split(" ")[0]} (${num(cl.count)})`
            : `${classShort(cl.id)} · ${cl.count >= 1000 ? `${(cl.count / 1000).toFixed(1)}k` : cl.count}`;
        const bw = Math.ceil(ctx.measureText(label).width + padX * 2 + 10);

        let bx = clamp(cx - bw * 0.5, minX, maxX - bw);
        let by = clamp(cy - bh * 0.5, minY, maxY - bh);

        // Spiral-step AABB collision avoidance so ZERO labels overlap (including starburst pills!)
        const collides = (x: number, y: number) =>
          placed.some(
            (p) =>
              x < p.bx + p.bw + 5 &&
              x + bw + 5 > p.bx &&
              y < p.by + p.bh + 4 &&
              y + bh + 4 > p.by,
          ) ||
          starburstAvoidRects.some(
            (r) =>
              x < r.x + r.w &&
              x + bw > r.x &&
              y < r.y + r.h &&
              y + bh > r.y,
          );

        if (collides(bx, by)) {
          let resolved = false;
          const offsets = [
            [0, -26],
            [0, 26],
            [28, -22],
            [-28, -22],
            [28, 22],
            [-28, 22],
            [0, -52],
            [0, 52],
            [56, 0],
            [-56, 0],
            [46, -42],
            [-46, -42],
            [46, 42],
            [-46, 42],
            [0, -78],
            [0, 78],
            [84, -26],
            [-84, -26],
            [84, 26],
            [-84, 26],
          ];
          for (const [oxStep, oyStep] of offsets) {
            const tx = clamp(bx + oxStep, minX, maxX - bw);
            const ty = clamp(by + oyStep, minY, maxY - bh);
            if (!collides(tx, ty)) {
              bx = tx;
              by = ty;
              resolved = true;
              break;
            }
          }
          if (!resolved) continue; // skip only if totally impossible in dense micro-viewport
        }

        placed.push({ cluster: cl, cx, cy, bx, by, bw, bh, label });
      }

      for (const b of placed) {
        const isSelClass =
          selection?.kind === "class" && selection.id.toUpperCase() === b.cluster.id.toUpperCase();
        const isHovClass = hover?.cluster?.id === b.cluster.id;
        const col = classColor(b.cluster.id, theme);

        // Subtle leader line if nudged from exact centroid
        const midX = b.bx + b.bw * 0.5;
        const midY = b.by + b.bh * 0.5;
        if (Math.hypot(midX - b.cx, midY - b.cy) > 14) {
          ctx.beginPath();
          ctx.strokeStyle = hexToRgba(col, isSelClass || isHovClass ? 0.85 : 0.42);
          ctx.lineWidth = 1;
          ctx.moveTo(b.cx, b.cy);
          ctx.lineTo(midX, midY);
          ctx.stroke();

          ctx.beginPath();
          ctx.fillStyle = col;
          ctx.arc(b.cx, b.cy, 2.5, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = isSelClass
          ? pal.beaconSelBg
          : isHovClass
            ? pal.beaconHoverBg
            : pal.beaconBg;
        ctx.strokeStyle = isSelClass ? pal.signal : isHovClass ? pal.ink : hexToRgba(col, 0.58);
        ctx.lineWidth = isSelClass ? 1.5 : 1;
        ctx.beginPath();
        ctx.roundRect(b.bx, b.by, b.bw, b.bh, 4);
        ctx.fill();
        ctx.stroke();

        // Color pip inside capsule
        ctx.beginPath();
        ctx.fillStyle = col;
        ctx.arc(b.bx + 9, b.by + b.bh * 0.5, 3, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = isSelClass || isHovClass ? pal.ink : pal.inkSoft;
        ctx.textBaseline = "middle";
        ctx.textAlign = "left";
        ctx.fillText(b.label, b.bx + 16, b.by + b.bh * 0.5 + 0.5);
      }
    }
    beaconsRef.current = placed;

    // 7. Hover point ring
    if (hover?.pt) {
      const [hsx, hsy] = worldToScreen(hover.pt.x, hover.pt.y, cam, w, h);
      ctx.beginPath();
      ctx.strokeStyle = pal.ink;
      ctx.lineWidth = 1.6;
      ctx.arc(hsx, hsy, ptRadius + 4.5, 0, Math.PI * 2);
      ctx.stroke();
    }
  }, [
    size,
    data,
    filteredPoints,
    colorMode,
    showLateral,
    showKev,
    showLabels,
    classFilter,
    selection,
    neighborsData,
    pointByReportId,
    hover,
    worldToScreen,
    theme,
    pal,
  ]);

  drawRef.current = draw;

  useEffect(() => {
    draw();
  }, [draw]);

  // Hit-testing: check cluster beacons first, then nearest point within radius
  const hitTest = useCallback(
    (sx: number, sy: number): { pt: SemanticMapPoint | null; cluster: SemanticCluster | null } => {
      for (let i = beaconsRef.current.length - 1; i >= 0; i--) {
        const b = beaconsRef.current[i];
        if (sx >= b.bx && sx <= b.bx + b.bw && sy >= b.by && sy <= b.by + b.bh) {
          return { pt: null, cluster: b.cluster };
        }
      }

      const cam = camRef.current;
      const { w, h } = size;
      const maxDist2 = 12 * 12;
      let bestPt: SemanticMapPoint | null = null;
      let bestD2 = maxDist2;

      // Prefer KEV/Lateral/Higher-vote reports when points overlap closely
      for (let i = 0; i < filteredPoints.length; i++) {
        const pt = filteredPoints[i];
        const [px, py] = worldToScreen(pt.x, pt.y, cam, w, h);
        const dx = px - sx;
        const dy = py - sy;
        const d2 = dx * dx + dy * dy;
        if (d2 < bestD2) {
          bestD2 = d2;
          bestPt = pt;
        }
      }
      return { pt: bestPt, cluster: null };
    },
    [filteredPoints, size, worldToScreen],
  );

  // Pointer drag + wheel zoom-to-cursor
  const dragRef = useRef<{
    active: boolean;
    moved: boolean;
    startX: number;
    startY: number;
    camX: number;
    camY: number;
  }>({ active: false, moved: false, startX: 0, startY: 0, camX: 0, camY: 0 });

  const onPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    e.currentTarget.setPointerCapture(e.pointerId);
    dragRef.current = {
      active: true,
      moved: false,
      startX: e.clientX - rect.left,
      startY: e.clientY - rect.top,
      camX: camRef.current.x,
      camY: camRef.current.y,
    };
  };

  const onPointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const [wx, wy] = screenToWorld(sx, sy, camRef.current, size.w, size.h);
    setCursorData({ x: wx, y: wy });

    if (dragRef.current.active) {
      const dx = sx - dragRef.current.startX;
      const dy = sy - dragRef.current.startY;
      if (Math.hypot(dx, dy) > 4) dragRef.current.moved = true;
      const [sx0, sy0] = scaleXY(size.w, size.h);
      const nx = clamp(dragRef.current.camX - dx / (sx0 * camRef.current.z), -1.6, 1.6);
      const ny = clamp(dragRef.current.camY + dy / (sy0 * camRef.current.z), -1.6, 1.6);
      camRef.current.x = nx;
      camRef.current.y = ny;
      targetCamRef.current.x = nx;
      targetCamRef.current.y = ny;
      draw();
      return;
    }

    const hit = hitTest(sx, sy);
    if (hit.pt || hit.cluster) {
      setHover({ pt: hit.pt, cluster: hit.cluster, sx, sy });
    } else if (hover) {
      setHover(null);
    }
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
      if (hit.cluster) {
        onSelect({ kind: "class", id: hit.cluster.id, name: hit.cluster.name });
        targetCamRef.current = {
          x: hit.cluster.x,
          y: hit.cluster.y,
          z: clamp(Math.max(camRef.current.z, 2.6), 1.8, 10),
        };
        scheduleAnim();
      } else if (hit.pt) {
        if (hit.pt.kind === 0 && typeof hit.pt.id === "number") {
          onSelect({
            kind: "report",
            id: hit.pt.id,
            title: hit.pt.title,
            program: hit.pt.prog,
            classId: hit.pt.clsId,
            x: hit.pt.x,
            y: hit.pt.y,
          });
        } else if (hit.pt.kind === 2) {
          onSelect({ kind: "cve", id: String(hit.pt.id) });
        } else {
          onSelect({
            kind: "lateral",
            id: hit.pt.id,
            title: hit.pt.title,
            source: hit.pt.src,
            topic: hit.pt.topic || hit.pt.prog,
            classId: hit.pt.clsId,
          });
        }
      }
    }
  };

  // Native non-passive wheel listener for smooth zoom-to-cursor
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      const cur = camRef.current;
      const factor = e.deltaY < 0 ? 1.24 : 1 / 1.24;
      const nextZ = clamp(cur.z * factor, 0.65, 18);
      const [wx, wy] = screenToWorld(sx, sy, cur, size.w, size.h);
      const [sx0, sy0] = scaleXY(size.w, size.h);
      const nextX = clamp(wx - (sx - size.w * 0.5) / (sx0 * nextZ), -1.6, 1.6);
      const nextY = clamp(wy + (sy - size.h * 0.5) / (sy0 * nextZ), -1.6, 1.6);
      cur.x = nextX;
      cur.y = nextY;
      cur.z = nextZ;
      targetCamRef.current = { x: nextX, y: nextY, z: nextZ };
      drawRef.current();
      onZoomChange(Math.round(nextZ * 100));
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, [size, screenToWorld, scaleXY, onZoomChange]);

  // Clamp tooltip inside viewport bounds
  const tipPos = useMemo(() => {
    if (!hover) return null;
    const tipW = 280;
    const tipH = 112;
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
          setCursorData(null);
        }}
        aria-label="2D PCA Semantic Vector Atlas of 15,316 HackerOne reports, 11 lateral corpora, and CISA KEV CVEs"
      />

      {loading && (
        <div className={s.lensCenterMsg}>
          <strong>Projecting 15,316 Int8 Embeddings...</strong>
          <span>Running deterministic 384d -&gt; 2D PCA over local SQLite vectors</span>
        </div>
      )}

      {!loading && error && (
        <div className={s.lensCenterMsg}>
          <strong style={{ color: "var(--kev)" }}>Semantic Vector Map Unavailable</strong>
          <span>{error}</span>
        </div>
      )}

      {/* Floating Hover Telemetry Card */}
      {hover && tipPos && (
        <div className={s.tooltip} style={{ left: tipPos.left, top: tipPos.top }}>
          {hover.cluster ? (
            <>
              <div className={s.tipTop}>
                <span className={s.tipBadge}>
                  <span className={s.sevDot} style={{ background: classColor(hover.cluster.id) }} />
                  CLUSTER · {hover.cluster.id}
                </span>
                <span>{hover.cluster.top_cwe || "CENTROID"}</span>
              </div>
              <div className={s.tipTitle}>{hover.cluster.name}</div>
              <div className={s.tipMeta}>
                <span>
                  <strong>{num(hover.cluster.count)}</strong> reports
                </span>
                {hover.cluster.bounty > 0 && (
                  <span>
                    <b>{money(hover.cluster.bounty)}</b>
                  </span>
                )}
                <span>Click to zoom + open intel</span>
              </div>
            </>
          ) : hover.pt ? (
            <>
              <div className={s.tipTop}>
                <span className={s.tipBadge}>
                  <span
                    className={s.sevDot}
                    style={{
                      background:
                        hover.pt.kind === 2
                          ? "#FF3B30"
                          : hover.pt.kind === 1
                            ? sourceColor(hover.pt.src, 1)
                            : classColor(hover.pt.clsId),
                    }}
                  />
                  {hover.pt.kind === 2
                    ? "CISA KEV"
                    : hover.pt.kind === 1
                      ? hover.pt.src
                      : `${hover.pt.clsId} · #${hover.pt.id}`}
                </span>
                <span>
                  {hover.pt.kind === 0 ? SEV_LABELS[hover.pt.sevIdx] : hover.pt.clsId || "LATERAL"}
                </span>
              </div>
              <div className={s.tipTitle}>{hover.pt.title || String(hover.pt.id)}</div>
              <div className={s.tipMeta}>
                {hover.pt.prog && (
                  <span>
                    <strong>{hover.pt.prog}</strong>
                  </span>
                )}
                {hover.pt.bounty > 0 && (
                  <span>
                    <b>{money(hover.pt.bounty)}</b>
                  </span>
                )}
                {hover.pt.votes > 0 && <span>{hover.pt.votes} votes</span>}
                <span>
                  PC ({hover.pt.x.toFixed(2)}, {hover.pt.y.toFixed(2)})
                </span>
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* Bottom-Left Compact Legend HUD */}
      <div className={s.legendHud}>
        {classFilter && (
          <button type="button" className={s.legendBtn} aria-pressed="true" onClick={onClearClassFilter}>
            Filter: {classFilter} ×
          </button>
        )}
        {colorMode === "severity" ? (
          <>
            {SEV_LABELS.map((lbl, idx) => (
              <span key={lbl} className={s.legendItem}>
                <span className={s.sevDot} style={{ background: sevColor(idx) }} />
                {lbl}
              </span>
            ))}
          </>
        ) : colorMode === "bounty" ? (
          <>
            <span className={s.legendItem}>
              <span className={s.sevDot} style={{ background: "#4A4539" }} /> $0
            </span>
            <span className={s.legendItem}>
              <span className={s.sevDot} style={{ background: "#E6A83A" }} /> $500+
            </span>
            <span className={s.legendItem}>
              <span className={s.sevDot} style={{ background: "#FF7838" }} /> $2.5k+
            </span>
            <span className={s.legendItem}>
              <span className={s.sevDot} style={{ background: "#FF422E" }} /> $10k+
            </span>
          </>
        ) : (
          <>
            <span className={s.legendItem}>
              <span className={s.sevDot} style={{ background: "#FF622E" }} /> H1 Reports ({num(data?.meta.total_reports ?? 0)})
            </span>
            {showLateral && (
              <span className={s.legendItem}>
                <span className={s.diamondMark} style={{ background: "#5EC98B" }} /> Lateral ({num(data?.meta.total_lateral ?? 0)})
              </span>
            )}
            {showKev && (
              <span className={s.legendItem}>
                <span className={s.ringMark} /> CISA KEV ({num(data?.meta.total_kev ?? 0)})
              </span>
            )}
          </>
        )}
      </div>

      {/* Bottom-Right Coordinate Readout */}
      <div className={s.coordHud}>
        <span>
          {cursorData
            ? `PC1 ${cursorData.x >= 0 ? "+" : ""}${cursorData.x.toFixed(3)} · PC2 ${cursorData.y >= 0 ? "+" : ""}${cursorData.y.toFixed(3)}`
            : "384d Int8 PCA · Click any dot for optical starburst"}
        </span>
      </div>
    </div>
  );
}
