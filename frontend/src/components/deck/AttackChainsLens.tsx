import { useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import type { RefObject } from "react";
import { num } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import type { ChainsResponse, DeckSelection, Graph, SemanticCluster } from "@/lib/types";
import type { ZoomHandle } from "./SemanticMapLens";
import { clamp, classColor, compactMoney, getOpticalCanvasColors, hexToRgba } from "./palette";
import s from "./deck.module.css";

type SimNode = {
  id: string;
  name: string;
  count: number;
  bounty: number;
  x: number;
  y: number;
  r: number;
  degree: number;
};

type ChainEdge = {
  source: string;
  target: string;
  count: number;
};

type BypassArc = {
  source: string;
  target: string;
  count: number;
};

type Cam = { x: number; y: number; z: number };

function buildInitialLayout(
  classList: { id: string; name: string; count: number; bounty: number }[],
  edges: ChainEdge[],
): SimNode[] {
  const deg = new Map<string, number>();
  for (const e of edges) {
    deg.set(e.source, (deg.get(e.source) || 0) + e.count);
    deg.set(e.target, (deg.get(e.target) || 0) + e.count);
  }
  const classes = [...classList].sort((a, b) => (deg.get(b.id) || 0) - (deg.get(a.id) || 0));
  const n = Math.max(1, classes.length);
  const maxCount = Math.max(1, ...classes.map((c) => c.count));

  // Place nodes on a clean precision double-ring / constellation before gentle force relaxation
  const nodes: SimNode[] = classes.map((c, i) => {
    const angle = -Math.PI / 2 + (i * Math.PI * 2) / n;
    const rad = i % 2 === 0 ? 225 : 272;
    return {
      id: c.id,
      name: c.name,
      count: c.count,
      bounty: c.bounty,
      x: Math.cos(angle) * rad,
      y: Math.sin(angle) * rad,
      r: clamp(16 + Math.sqrt(c.count / maxCount) * 18, 16, 34),
      degree: deg.get(c.id) || 0,
    };
  });

  const byId = new Map(nodes.map((nd) => [nd.id, nd]));
  const maxEdge = Math.max(1, ...edges.map((e) => e.count));

  // Deterministic 70-step force relaxation so closely chained classes pull gracefully nearer
  for (let step = 0; step < 70; step++) {
    const fx = new Float64Array(nodes.length);
    const fy = new Float64Array(nodes.length);

    // Pairwise repulsion
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x;
        const dy = nodes[j].y - nodes[i].y;
        const dist = Math.hypot(dx, dy) || 0.1;
        const minDist = nodes[i].r + nodes[j].r + 74;
        const rep = dist < minDist ? (minDist - dist) * 0.25 : 1400 / (dist * dist + 100);
        const ux = dx / dist;
        const uy = dy / dist;
        fx[i] -= ux * rep;
        fy[i] -= uy * rep;
        fx[j] += ux * rep;
        fy[j] += uy * rep;
      }
    }

    // Gentle attraction along edges
    for (const e of edges) {
      const a = byId.get(e.source);
      const b = byId.get(e.target);
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const ideal = 250 - (e.count / maxEdge) * 90;
      const pull = (dist - ideal) * 0.008 * (0.4 + e.count / maxEdge);
      const ai = nodes.indexOf(a);
      const bi = nodes.indexOf(b);
      fx[ai] += (dx / dist) * pull;
      fy[ai] += (dy / dist) * pull;
      fx[bi] -= (dx / dist) * pull;
      fy[bi] -= (dy / dist) * pull;
    }

    // Soft orbital gravity around r=235 so constellation stays centered and optical
    for (let i = 0; i < nodes.length; i++) {
      const dist = Math.hypot(nodes[i].x, nodes[i].y) || 1;
      const targetR = clamp(dist, 125, 295);
      const radial = (targetR - dist) * 0.05;
      fx[i] += (nodes[i].x / dist) * radial;
      fy[i] += (nodes[i].y / dist) * radial;
      nodes[i].x = clamp(nodes[i].x + clamp(fx[i], -14, 14), -340, 340);
      nodes[i].y = clamp(nodes[i].y + clamp(fy[i], -14, 14), -290, 290);
    }
  }

  return nodes;
}

function pointToQuadDist(
  px: number,
  py: number,
  x0: number,
  y0: number,
  cpx: number,
  cpy: number,
  x1: number,
  y1: number,
): number {
  let minD = Infinity;
  for (let t = 0.1; t <= 0.9; t += 0.1) {
    const mt = 1 - t;
    const x = mt * mt * x0 + 2 * mt * t * cpx + t * t * x1;
    const y = mt * mt * y0 + 2 * mt * t * cpy + t * t * y1;
    const d = Math.hypot(px - x, py - y);
    if (d < minD) minD = d;
  }
  return minD;
}

export default function AttackChainsLens({
  graph,
  clusters = [],
  chains,
  loading,
  error,
  showCooccurrence,
  showBypasses,
  minWeight,
  selection,
  zoomRef,
  onZoomChange,
  onSelect,
}: {
  graph: Graph;
  clusters?: SemanticCluster[];
  chains: ChainsResponse | null;
  loading?: boolean;
  error?: string | null;
  showCooccurrence: boolean;
  showBypasses: boolean;
  minWeight: number;
  selection: DeckSelection;
  zoomRef: RefObject<ZoomHandle | null>;
  onZoomChange: (pct: number) => void;
  onSelect: (sel: DeckSelection) => void;
}) {
  const { theme } = useTheme();
  const pal = useMemo(() => getOpticalCanvasColors(theme), [theme]);
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 1000, h: 680 });
  const [hoverNode, setHoverNode] = useState<SimNode | null>(null);
  const [hoverEdge, setHoverEdge] = useState<ChainEdge | null>(null);
  const [hoverPos, setHoverPos] = useState({ x: 0, y: 0 });

  const camRef = useRef<Cam>({ x: 0, y: 0, z: 1 });
  const nodesRef = useRef<SimNode[]>([]);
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

  const allEdges = useMemo<ChainEdge[]>(() => {
    if (chains?.class_links?.length) {
      return chains.class_links
        .filter((e) => e.source !== e.target && e.count > 0)
        .map((e) => ({ source: e.source.toUpperCase(), target: e.target.toUpperCase(), count: e.count }));
    }
    return graph.links
      .filter(([a, b, c]) => a !== b && c > 0)
      .map(([a, b, c]) => ({ source: a.toUpperCase(), target: b.toUpperCase(), count: c }));
  }, [chains, graph.links]);

  const visibleEdges = useMemo(
    () => (showCooccurrence ? allEdges.filter((e) => e.count >= minWeight) : []),
    [allEdges, showCooccurrence, minWeight],
  );

  const bypassArcs = useMemo<BypassArc[]>(() => {
    if (!showBypasses || !chains?.fix_chains?.length) return [];
    const counts = new Map<string, BypassArc>();
    for (const fc of chains.fix_chains) {
      const a = (fc.report_class || "").toUpperCase();
      const b = (fc.ref_class || "").toUpperCase();
      if (!a || !b) continue;
      const key = `${a}->${b}`;
      const existing = counts.get(key);
      if (existing) existing.count++;
      else counts.set(key, { source: a, target: b, count: 1 });
    }
    return [...counts.values()];
  }, [showBypasses, chains]);

  const classNodesSource = useMemo(() => {
    if (graph.classes.length > 0) return graph.classes;
    return clusters.map((c) => ({ id: c.id, name: c.name, count: c.count, bounty: c.bounty }));
  }, [graph.classes, clusters]);

  // Initialize node positions when classes load
  useEffect(() => {
    if (!classNodesSource.length) return;
    nodesRef.current = buildInitialLayout(classNodesSource, allEdges);
    drawRef.current();
  }, [classNodesSource, allEdges]);

  const baseScale = useCallback((w: number, h: number) => Math.min(w / 780, h / 650), []);

  const worldToScreen = useCallback(
    (wx: number, wy: number, cam: Cam, w: number, h: number): [number, number] => {
      const s0 = baseScale(w, h) * cam.z;
      return [w * 0.5 + (wx - cam.x) * s0, h * 0.5 + (wy - cam.y) * s0];
    },
    [baseScale],
  );

  const screenToWorld = useCallback(
    (sx: number, sy: number, cam: Cam, w: number, h: number): [number, number] => {
      const s0 = baseScale(w, h) * cam.z;
      return [cam.x + (sx - w * 0.5) / s0, cam.y + (sy - h * 0.5) / s0];
    },
    [baseScale],
  );

  useImperativeHandle(
    zoomRef,
    () => ({
      zoomIn: () => {
        camRef.current.z = clamp(camRef.current.z * 1.3, 0.55, 4.5);
        onZoomChange(Math.round(camRef.current.z * 100));
        drawRef.current();
      },
      zoomOut: () => {
        camRef.current.z = clamp(camRef.current.z / 1.3, 0.55, 4.5);
        onZoomChange(Math.round(camRef.current.z * 100));
        drawRef.current();
      },
      reset: () => {
        camRef.current = { x: 0, y: 0, z: 1 };
        nodesRef.current = buildInitialLayout(classNodesSource, allEdges);
        onZoomChange(100);
        drawRef.current();
      },
    }),
    [classNodesSource, allEdges, onZoomChange],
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

    const cam = camRef.current;
    const nodes = nodesRef.current;
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const s0 = baseScale(w, h) * cam.z;

    // 1. Ambient Optical Calibration Rings
    const [ox, oy] = worldToScreen(0, 0, cam, w, h);
    ctx.save();
    ctx.strokeStyle = pal.gridLine;
    ctx.lineWidth = 1;
    for (const rad of [150, 245, 315]) {
      ctx.beginPath();
      ctx.setLineDash(rad === 245 ? [] : [3, 6]);
      ctx.arc(ox, oy, rad * s0, 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.setLineDash([]);
    ctx.restore();

    // Determine active ego-network focus (hover overrides selection cleanly)
    const activeNodeId =
      hoverNode?.id ??
      (selection?.kind === "class" ? selection.id.toUpperCase() : null);
    const activeEdge =
      hoverEdge ??
      (selection?.kind === "chain_edge"
        ? { source: selection.source.toUpperCase(), target: selection.target.toUpperCase(), count: selection.count }
        : null);

    const egoNeighbors = new Set<string>();
    if (activeNodeId) {
      egoNeighbors.add(activeNodeId);
      for (const e of visibleEdges) {
        if (e.source === activeNodeId) egoNeighbors.add(e.target);
        else if (e.target === activeNodeId) egoNeighbors.add(e.source);
      }
      for (const b of bypassArcs) {
        if (b.source === activeNodeId) egoNeighbors.add(b.target);
        else if (b.target === activeNodeId) egoNeighbors.add(b.source);
      }
    } else if (activeEdge) {
      egoNeighbors.add(activeEdge.source);
      egoNeighbors.add(activeEdge.target);
    }
    const egoActive = Boolean(activeNodeId || activeEdge);

    const maxEdgeCount = Math.max(1, ...visibleEdges.map((e) => e.count));

    // 2. Co-occurrence Chords
    for (const e of visibleEdges) {
      const a = byId.get(e.source);
      const b = byId.get(e.target);
      if (!a || !b) continue;
      const [x0, y0] = worldToScreen(a.x, a.y, cam, w, h);
      const [x1, y1] = worldToScreen(b.x, b.y, cam, w, h);

      // Pull control point slightly toward optical center for clean chord rhythm
      const cpx = (x0 + x1) * 0.5 * 0.78 + ox * 0.22;
      const cpy = (y0 + y1) * 0.5 * 0.78 + oy * 0.22;

      const isDirectEdge =
        activeEdge &&
        ((activeEdge.source === e.source && activeEdge.target === e.target) ||
          (activeEdge.source === e.target && activeEdge.target === e.source));
      const isConnected =
        isDirectEdge ||
        (activeNodeId !== null && (e.source === activeNodeId || e.target === activeNodeId));

      const norm = e.count / maxEdgeCount;
      const width = clamp(0.8 + norm * 4.2, 0.8, 5);

      ctx.beginPath();
      if (isDirectEdge) {
        ctx.strokeStyle = pal.signal;
        ctx.lineWidth = Math.max(2.6, width + 1.2);
      } else if (isConnected) {
        ctx.strokeStyle = hexToRgba(pal.signal, clamp(0.45 + norm * 0.5, 0.45, 0.94));
        ctx.lineWidth = Math.max(1.5, width);
      } else {
        ctx.strokeStyle = egoActive
          ? pal.edgeDim
          : hexToRgba(pal.edgeNeutral, clamp(0.18 + norm * 0.44, 0.18, 0.62));
        ctx.lineWidth = width;
      }
      ctx.moveTo(x0, y0);
      ctx.quadraticCurveTo(cpx, cpy, x1, y1);
      ctx.stroke();

      // Render crisp tabular edge weight badge on isolated ego edges
      if (isConnected) {
        const bx = 0.25 * x0 + 0.5 * cpx + 0.25 * x1;
        const by = 0.25 * y0 + 0.5 * cpy + 0.25 * y1;
        const txt = String(e.count);
        ctx.font = '600 9.5px "Recursive", ui-monospace, monospace';
        const tw = ctx.measureText(txt).width + 8;
        ctx.fillStyle = isDirectEdge ? pal.signal : pal.badgeBg;
        ctx.strokeStyle = isDirectEdge ? pal.ink : hexToRgba(pal.signal, 0.6);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(bx - tw * 0.5, by - 8, tw, 16, 3);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = isDirectEdge ? pal.bg : pal.ink;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(txt, bx, by + 0.5);
      }
    }

    // 3. Emerald Fix-Regression Bypass Arcs
    for (const bArc of bypassArcs) {
      const a = byId.get(bArc.source);
      const b = byId.get(bArc.target);
      if (!a || !b) continue;
      const isConnected =
        !egoActive ||
        (activeNodeId !== null && (bArc.source === activeNodeId || bArc.target === activeNodeId)) ||
        (activeEdge !== null &&
          ((activeEdge.source === bArc.source && activeEdge.target === bArc.target) ||
            (activeEdge.source === bArc.target && activeEdge.target === bArc.source)));

      const [x0, y0] = worldToScreen(a.x, a.y, cam, w, h);
      const [x1, y1] = worldToScreen(b.x, b.y, cam, w, h);

      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = isConnected ? hexToRgba(pal.local, 0.88) : hexToRgba(pal.local, 0.12);
      ctx.lineWidth = isConnected ? clamp(1.3 + bArc.count * 0.25, 1.3, 3.2) : 1;

      if (a.id === b.id) {
        // Self-loop fix regression (same class bypassed again)
        const loopR = a.r * s0 + 11;
        const ang = Math.atan2(y0 - oy, x0 - ox);
        const lx = x0 + Math.cos(ang) * loopR;
        const ly = y0 + Math.sin(ang) * loopR;
        ctx.beginPath();
        ctx.arc(lx, ly, 11, 0, Math.PI * 2);
        ctx.stroke();
      } else {
        // Curve outward slightly opposite to co-occurrence chord so both are legible
        const mx = (x0 + x1) * 0.5;
        const my = (y0 + y1) * 0.5;
        const dx = x1 - x0;
        const dy = y1 - y0;
        const len = Math.hypot(dx, dy) || 1;
        const cpx = mx - (dy / len) * 32;
        const cpy = my + (dx / len) * 32;
        ctx.beginPath();
        ctx.moveTo(x0, y0);
        ctx.quadraticCurveTo(cpx, cpy, x1, y1);
        ctx.stroke();
      }
      ctx.restore();
    }

    // 4. Class Nodes
    for (const nd of nodes) {
      const [nx, ny] = worldToScreen(nd.x, nd.y, cam, w, h);
      const nr = clamp(nd.r * s0, 14, 42);
      const col = classColor(nd.id, theme);
      const isPrimary = nd.id === activeNodeId;
      const inEgo = !egoActive || egoNeighbors.has(nd.id);

      ctx.save();
      ctx.globalAlpha = inEgo ? 1 : 0.16;

      // Outer halo on active node
      if (isPrimary) {
        ctx.beginPath();
        ctx.fillStyle = hexToRgba(pal.signal, 0.18);
        ctx.arc(nx, ny, nr + 9, 0, Math.PI * 2);
        ctx.fill();
      }

      // Machined instrument disc
      ctx.beginPath();
      ctx.fillStyle = pal.panel;
      ctx.strokeStyle = isPrimary ? pal.signal : col;
      ctx.lineWidth = isPrimary ? 2.4 : 1.7;
      ctx.arc(nx, ny, nr, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      // Inner colored accent ring
      ctx.beginPath();
      ctx.strokeStyle = hexToRgba(col, 0.28);
      ctx.lineWidth = 3;
      ctx.arc(nx, ny, Math.max(4, nr - 3.5), 0, Math.PI * 2);
      ctx.stroke();

      // Node short code + compact count
      ctx.fillStyle = pal.ink;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = `700 ${clamp(Math.round(nr * 0.44), 9, 13)}px "Recursive", ui-monospace, monospace`;
      ctx.fillText(nd.id, nx, ny - (nr >= 20 ? 4 : 0));

      if (nr >= 20) {
        ctx.fillStyle = pal.dim;
        ctx.font = '500 9px "Recursive", ui-monospace, monospace';
        ctx.fillText(nd.count >= 1000 ? `${(nd.count / 1000).toFixed(1)}k` : String(nd.count), nx, ny + 8);
      }
      ctx.restore();
    }
  }, [size, visibleEdges, bypassArcs, hoverNode, hoverEdge, selection, baseScale, worldToScreen, theme, pal]);

  drawRef.current = draw;
  useEffect(() => {
    draw();
  }, [draw]);

  // Hit-testing nodes then edges
  const hitTest = useCallback(
    (sx: number, sy: number): { node: SimNode | null; edge: ChainEdge | null } => {
      const cam = camRef.current;
      const { w, h } = size;
      const s0 = baseScale(w, h) * cam.z;
      const nodes = nodesRef.current;

      for (let i = nodes.length - 1; i >= 0; i--) {
        const nd = nodes[i];
        const [nx, ny] = worldToScreen(nd.x, nd.y, cam, w, h);
        const nr = clamp(nd.r * s0, 14, 42) + 4;
        if (Math.hypot(sx - nx, sy - ny) <= nr) {
          return { node: nd, edge: null };
        }
      }

      const byId = new Map(nodes.map((n) => [n.id, n]));
      const [ox, oy] = worldToScreen(0, 0, cam, w, h);
      let bestEdge: ChainEdge | null = null;
      let bestDist = 9;
      for (const e of visibleEdges) {
        const a = byId.get(e.source);
        const b = byId.get(e.target);
        if (!a || !b) continue;
        const [x0, y0] = worldToScreen(a.x, a.y, cam, w, h);
        const [x1, y1] = worldToScreen(b.x, b.y, cam, w, h);
        const cpx = (x0 + x1) * 0.5 * 0.78 + ox * 0.22;
        const cpy = (y0 + y1) * 0.5 * 0.78 + oy * 0.22;
        const d = pointToQuadDist(sx, sy, x0, y0, cpx, cpy, x1, y1);
        if (d < bestDist) {
          bestDist = d;
          bestEdge = e;
        }
      }
      return { node: null, edge: bestEdge };
    },
    [size, visibleEdges, baseScale, worldToScreen],
  );

  // Node drag + canvas pan
  const dragRef = useRef<{
    mode: "none" | "node" | "pan";
    node: SimNode | null;
    moved: boolean;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
  }>({ mode: "none", node: null, moved: false, startX: 0, startY: 0, origX: 0, origY: 0 });

  const onPointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    e.currentTarget.setPointerCapture(e.pointerId);
    const hit = hitTest(sx, sy);
    if (hit.node) {
      dragRef.current = {
        mode: "node",
        node: hit.node,
        moved: false,
        startX: sx,
        startY: sy,
        origX: hit.node.x,
        origY: hit.node.y,
      };
    } else {
      dragRef.current = {
        mode: "pan",
        node: null,
        moved: false,
        startX: sx,
        startY: sy,
        origX: camRef.current.x,
        origY: camRef.current.y,
      };
    }
  };

  const onPointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    setHoverPos({ x: sx, y: sy });

    const dr = dragRef.current;
    if (dr.mode !== "none") {
      const dx = sx - dr.startX;
      const dy = sy - dr.startY;
      if (Math.hypot(dx, dy) > 4) dr.moved = true;
      const s0 = baseScale(size.w, size.h) * camRef.current.z;
      if (dr.mode === "node" && dr.node) {
        dr.node.x = clamp(dr.origX + dx / s0, -450, 450);
        dr.node.y = clamp(dr.origY + dy / s0, -380, 380);
      } else if (dr.mode === "pan") {
        camRef.current.x = clamp(dr.origX - dx / s0, -420, 420);
        camRef.current.y = clamp(dr.origY - dy / s0, -360, 360);
      }
      draw();
      return;
    }

    const hit = hitTest(sx, sy);
    setHoverNode(hit.node);
    setHoverEdge(hit.edge);
  };

  const onPointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const wasMoved = dragRef.current.moved;
    dragRef.current.mode = "none";
    dragRef.current.node = null;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }

    if (!wasMoved) {
      const hit = hitTest(sx, sy);
      if (hit.node) {
        onSelect({ kind: "class", id: hit.node.id, name: hit.node.name });
      } else if (hit.edge) {
        onSelect({
          kind: "chain_edge",
          source: hit.edge.source,
          target: hit.edge.target,
          count: hit.edge.count,
        });
      }
    }
  };

  // Smooth zoom-to-cursor wheel handler
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      const cur = camRef.current;
      const factor = e.deltaY < 0 ? 1.2 : 1 / 1.2;
      const nextZ = clamp(cur.z * factor, 0.55, 4.5);
      const [wx, wy] = screenToWorld(sx, sy, cur, size.w, size.h);
      const nextScale = baseScale(size.w, size.h) * nextZ;
      cur.x = clamp(wx - (sx - size.w * 0.5) / nextScale, -420, 420);
      cur.y = clamp(wy - (sy - size.h * 0.5) / nextScale, -360, 360);
      cur.z = nextZ;
      onZoomChange(Math.round(nextZ * 100));
      drawRef.current();
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, [size, screenToWorld, baseScale, onZoomChange]);

  const tipPos = useMemo(() => {
    if (!hoverNode && !hoverEdge) return null;
    const tipW = 264;
    const tipH = 96;
    const left = hoverPos.x + 16 + tipW > size.w - 10 ? Math.max(10, hoverPos.x - tipW - 14) : hoverPos.x + 16;
    const top = hoverPos.y + 14 + tipH > size.h - 48 ? Math.max(10, hoverPos.y - tipH - 12) : hoverPos.y + 14;
    return { left, top };
  }, [hoverNode, hoverEdge, hoverPos, size]);

  return (
    <div ref={wrapRef} className={s.stage}>
      <canvas
        ref={canvasRef}
        className={`${s.canvas} ${hoverNode || hoverEdge ? s.canvasPointer : ""}`}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => {
          setHoverNode(null);
          setHoverEdge(null);
        }}
        aria-label="Interactive Attack Chains and Fix-Regression Bypass Network"
      />

      {loading && classNodesSource.length === 0 && (
        <div className={s.lensCenterMsg}>
          <strong>Tracing Cross-Class Attack Chains...</strong>
          <span>Loading co-occurrence chords and fix-regression bypass links</span>
        </div>
      )}

      {!loading && error && classNodesSource.length === 0 && (
        <div className={s.lensCenterMsg}>
          <strong style={{ color: "var(--kev)" }}>Attack Chains Error</strong>
          <span>{error}</span>
        </div>
      )}

      {(hoverNode || hoverEdge) && tipPos && (
        <div className={s.tooltip} style={{ left: tipPos.left, top: tipPos.top }}>
          {hoverNode ? (
            <>
              <div className={s.tipTop}>
                <span className={s.tipBadge}>
                  <span className={s.sevDot} style={{ background: classColor(hoverNode.id) }} />
                  CLASS NODE · {hoverNode.id}
                </span>
                <span>DRAG OR CLICK</span>
              </div>
              <div className={s.tipTitle}>{hoverNode.name}</div>
              <div className={s.tipMeta}>
                <span>
                  <strong>{num(hoverNode.count)}</strong> reports
                </span>
                {hoverNode.bounty > 0 && (
                  <span>
                    <b>{compactMoney(hoverNode.bounty)}</b>
                  </span>
                )}
                <span>{num(hoverNode.degree)} chain links</span>
              </div>
            </>
          ) : hoverEdge ? (
            <>
              <div className={s.tipTop}>
                <span className={s.tipBadge}>CHAIN EDGE</span>
                <span>CLICK TO INSPECT</span>
              </div>
              <div className={s.tipTitle}>
                {hoverEdge.source} ↔ {hoverEdge.target}
              </div>
              <div className={s.tipMeta}>
                <span>
                  <b>{num(hoverEdge.count)}</b> co-occurring chain reports
                </span>
              </div>
            </>
          ) : null}
        </div>
      )}

      <div className={s.legendHud}>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "#FF622E" }} />
          Co-occurrence Chords ({num(visibleEdges.length)})
        </span>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "#5EC98B" }} />
          Fix-Regression Bypasses ({num(chains?.total_refs ?? bypassArcs.length)})
        </span>
        <span>Hover any node to isolate ego network · Drag nodes to rearrange</span>
      </div>
    </div>
  );
}
