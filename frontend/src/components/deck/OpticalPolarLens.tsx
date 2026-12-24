import { useEffect, useMemo, useRef, useState } from "react";
import { money, num, pct } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import type { DeckSelection, Graph, GraphClass, GraphWeakness } from "@/lib/types";
import { sevIndex } from "@/lib/taxonomy";
import { classColor, compactMoney, getOpticalCanvasColors, sevColor } from "./palette";
import s from "./deck.module.css";

export type PolarMetric = "reports" | "bounty";
export type PolarColor = "class" | "severity";

type ArcSeg = {
  key: string;
  start: number;
  end: number;
  mid: number;
  spanDeg: number;
  value: number;
  color: string;
  cls: GraphClass;
  weakness?: GraphWeakness;
  label: string;
  shortLabel: string;
};

type CalloutItem = {
  key: string;
  side: "left" | "right";
  anchorX: number;
  anchorY: number;
  elbowX: number;
  elbowY: number;
  y: number;
  x: number;
  label: string;
  countText: string;
  color: string;
  active: boolean;
  seg: ArcSeg;
};

function polarToCartesian(cx: number, cy: number, r: number, angleRad: number): [number, number] {
  return [cx + Math.cos(angleRad) * r, cy + Math.sin(angleRad) * r];
}

export function annularArcPath(
  cx: number,
  cy: number,
  rIn: number,
  rOut: number,
  startRad: number,
  endRad: number,
): string {
  const span = Math.max(0.002, endRad - startRad);
  const a0 = startRad;
  const a1 = startRad + Math.min(span, Math.PI * 2 - 0.002);
  const large = a1 - a0 > Math.PI ? 1 : 0;
  const [x0, y0] = polarToCartesian(cx, cy, rOut, a0);
  const [x1, y1] = polarToCartesian(cx, cy, rOut, a1);
  const [x2, y2] = polarToCartesian(cx, cy, rIn, a1);
  const [x3, y3] = polarToCartesian(cx, cy, rIn, a0);
  return `M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${rOut.toFixed(2)} ${rOut.toFixed(2)} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)} L ${x2.toFixed(2)} ${y2.toFixed(2)} A ${rIn.toFixed(2)} ${rIn.toFixed(2)} 0 ${large} 0 ${x3.toFixed(2)} ${y3.toFixed(2)} Z`;
}

/**
 * Allocate proportional arc spans with a minimum angle floor, iteratively renormalizing
 * flexible arcs so `sum(spans) + pad * count === totalAngle` (exact 2*PI with zero overlap!).
 */
export function allocatePolarArcs(
  values: number[],
  totalAngle: number,
  minSpan: number,
  pad: number,
): number[] {
  const n = values.length;
  if (n === 0) return [];
  const usable = Math.max(0.01, totalAngle - pad * n);
  const effMin = Math.min(minSpan, usable / n);
  const weights = values.map((v) => Math.max(0, Number.isFinite(v) ? v : 0));
  const clamped = new Array<boolean>(n).fill(false);
  const spans = new Array<number>(n).fill(0);

  for (let iter = 0; iter < n + 1; iter++) {
    let clampedCount = 0;
    let flexWeight = 0;
    for (let i = 0; i < n; i++) {
      if (clamped[i]) clampedCount++;
      else flexWeight += weights[i];
    }
    const remaining = Math.max(0, usable - clampedCount * effMin);
    const flexCount = n - clampedCount;
    let newlyClamped = false;

    for (let i = 0; i < n; i++) {
      if (clamped[i]) {
        spans[i] = effMin;
        continue;
      }
      const share = flexWeight > 0 ? (weights[i] / flexWeight) * remaining : remaining / Math.max(1, flexCount);
      if (share < effMin - 1e-12) {
        clamped[i] = true;
        spans[i] = effMin;
        newlyClamped = true;
      } else {
        spans[i] = share;
      }
    }
    if (!newlyClamped) break;
  }

  return spans;
}

function meanSevIndex(c: GraphClass): number {
  if (!c.weaknesses.length) return 1;
  let wSum = 0;
  let sSum = 0;
  for (const w of c.weaknesses) {
    const wt = Math.max(1, w.count);
    wSum += wt;
    if (w.sev && /^[0-4]+$/.test(w.sev)) {
      let avg = 0;
      for (let i = 0; i < w.sev.length; i++) avg += Number(w.sev[i]);
      sSum += (avg / w.sev.length) * wt;
    } else {
      sSum += sevIndex(w.sev) * wt;
    }
  }
  return Math.round(sSum / Math.max(1, wSum));
}

function weaknessSevIndex(w: GraphWeakness): number {
  if (w.sev && /^[0-4]+$/.test(w.sev)) {
    let sum = 0;
    for (let i = 0; i < w.sev.length; i++) sum += Number(w.sev[i]);
    return Math.round(sum / w.sev.length);
  }
  return sevIndex(w.sev);
}

function wrapLines(text: string, maxChars: number, maxLines = 3): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let cur = "";
  for (const word of words) {
    if (!cur) {
      cur = word;
    } else if ((cur + " " + word).length <= maxChars) {
      cur += " " + word;
    } else {
      lines.push(cur);
      cur = word;
      if (lines.length === maxLines - 1) break;
    }
  }
  if (cur && lines.length < maxLines) lines.push(cur);
  if (lines.length === maxLines && words.join(" ").length > lines.join(" ").length) {
    lines[maxLines - 1] = lines[maxLines - 1].slice(0, Math.max(4, maxChars - 1)) + "...";
  }
  return lines;
}

export default function OpticalPolarLens({
  graph,
  loading,
  error,
  metric,
  colorMode,
  focusedClassId,
  tableView = false,
  selection,
  onFocusClass,
  onSelect,
  onRetry,
}: {
  graph: Graph;
  loading?: boolean;
  error?: string | null;
  metric: PolarMetric;
  colorMode: PolarColor;
  focusedClassId: string | null;
  tableView?: boolean;
  selection: DeckSelection;
  onFocusClass: (classId: string | null) => void;
  onSelect: (sel: DeckSelection) => void;
  onRetry?: () => void;
}) {
  const { theme } = useTheme();
  const pal = useMemo(() => getOpticalCanvasColors(theme), [theme]);
  const wrapRef = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 1000, h: 680 });
  const [hovered, setHovered] = useState<ArcSeg | null>(null);

  useEffect(() => {
    setHovered(null);
  }, [focusedClassId, selection]);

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

  const cx = size.w * 0.5;
  const cy = size.h * 0.5 - 6;
  const railOpen = selection !== null;
  const maxR = Math.max(136, Math.min(size.w * (railOpen ? 0.305 : 0.335), size.h * 0.405));

  const rBezel = maxR * 0.99;
  const rOuter2 = maxR * 0.89;
  const rInner2 = maxR * 0.72;
  const rOuter1 = maxR * 0.68;
  const rInner1 = maxR * 0.50;
  const rAperture = rInner1 - 12;

  const focusedClass = useMemo(
    () =>
      focusedClassId
        ? graph.classes.find((c) => c.id.toUpperCase() === focusedClassId.toUpperCase()) ?? null
        : null,
    [graph.classes, focusedClassId],
  );

  const { innerArcs, outerArcs, totalMetric } = useMemo(() => {
    const classes = [...graph.classes].sort((a, b) =>
      metric === "bounty" ? b.bounty - a.bounty : b.count - a.count,
    );
    const valOfClass = (c: GraphClass) => (metric === "bounty" ? Math.max(1, c.bounty) : Math.max(1, c.count));
    const valOfWeak = (w: GraphWeakness) => (metric === "bounty" ? Math.max(1, w.bounty) : Math.max(1, w.count));

    const inner: ArcSeg[] = [];
    const outer: ArcSeg[] = [];
    const startOffset = -Math.PI / 2;

    if (focusedClass) {
      const weaks = [...focusedClass.weaknesses].sort((a, b) => valOfWeak(b) - valOfWeak(a));
      const total = weaks.reduce((t, w) => t + valOfWeak(w), 0) || 1;
      const baseCol = colorMode === "severity" ? sevColor(meanSevIndex(focusedClass), theme) : classColor(focusedClass.id, theme);

      inner.push({
        key: `cls:${focusedClass.id}`,
        start: startOffset,
        end: startOffset + Math.PI * 2 - 0.004,
        mid: startOffset + Math.PI,
        spanDeg: 360,
        value: valOfClass(focusedClass),
        color: baseCol,
        cls: focusedClass,
        label: focusedClass.name,
        shortLabel: focusedClass.id,
      });

      const pad = weaks.length > 1 ? Math.min(0.022, (Math.PI * 0.35) / weaks.length) : 0;
      const spans = allocatePolarArcs(
        weaks.map((w) => valOfWeak(w)),
        Math.PI * 2,
        0.012,
        pad,
      );
      let cursor = startOffset;
      for (let i = 0; i < weaks.length; i++) {
        const w = weaks[i];
        const v = valOfWeak(w);
        const span = spans[i];
        const a0 = cursor;
        const a1 = cursor + span;
        cursor = a1 + pad;
        outer.push({
          key: `wk:${focusedClass.id}:${w.name}`,
          start: a0,
          end: a1,
          mid: (a0 + a1) * 0.5,
          spanDeg: ((a1 - a0) * 180) / Math.PI,
          value: v,
          color: colorMode === "severity" ? sevColor(weaknessSevIndex(w), theme) : classColor(focusedClass.id, theme),
          cls: focusedClass,
          weakness: w,
          label: w.name,
          shortLabel: w.name,
        });
      }

      return { innerArcs: inner, outerArcs: outer, totalMetric: total };
    }

    const total = classes.reduce((t, c) => t + valOfClass(c), 0) || 1;
    const pad = classes.length > 1 ? Math.min(0.022, (Math.PI * 0.35) / classes.length) : 0;
    const classSpans = allocatePolarArcs(
      classes.map((c) => valOfClass(c)),
      Math.PI * 2,
      0.032,
      pad,
    );
    let cursor = startOffset;

    for (let ci = 0; ci < classes.length; ci++) {
      const c = classes[ci];
      const cv = valOfClass(c);
      const span = classSpans[ci];
      const a0 = cursor;
      const a1 = cursor + span;
      cursor = a1 + pad;

      const col = colorMode === "severity" ? sevColor(meanSevIndex(c), theme) : classColor(c.id, theme);
      inner.push({
        key: `cls:${c.id}`,
        start: a0,
        end: a1,
        mid: (a0 + a1) * 0.5,
        spanDeg: ((a1 - a0) * 180) / Math.PI,
        value: cv,
        color: col,
        cls: c,
        label: c.name,
        shortLabel: c.id,
      });

      const weaks = [...c.weaknesses].sort((a, b) => valOfWeak(b) - valOfWeak(a));
      const wTotal = weaks.reduce((t, w) => t + valOfWeak(w), 0) || 1;
      const shown = weaks.slice(0, 6);
      const wGap = shown.length > 1 ? Math.min(0.008, (span * 0.16) / shown.length) : 0;
      const wUsable = Math.max(0.01, span - wGap * Math.max(0, shown.length - 1));
      let wCur = a0;

      for (const w of shown) {
        const wv = valOfWeak(w);
        const wSpan = (wv / wTotal) * wUsable;
        if (wSpan < 0.008) continue;
        const wa0 = wCur;
        const wa1 = Math.min(a1, wCur + wSpan);
        wCur = wa1 + wGap;
        outer.push({
          key: `wk:${c.id}:${w.name}`,
          start: wa0,
          end: wa1,
          mid: (wa0 + wa1) * 0.5,
          spanDeg: ((wa1 - wa0) * 180) / Math.PI,
          value: wv,
          color: colorMode === "severity" ? sevColor(weaknessSevIndex(w), theme) : classColor(c.id, theme),
          cls: c,
          weakness: w,
          label: w.name,
          shortLabel: w.name,
        });
      }
    }

    return { innerArcs: inner, outerArcs: outer, totalMetric: total };
  }, [graph.classes, metric, colorMode, focusedClass, theme]);

  const callouts = useMemo<CalloutItem[]>(() => {
    if (focusedClass && outerArcs.length <= 1) return [];
    const sourceArcs = focusedClass
      ? outerArcs.filter((a) => a.spanDeg >= 12)
      : innerArcs.filter((a) => a.spanDeg >= 9.5);

    const anchorR = focusedClass ? rOuter2 + 4 : rBezel + 5;
    const elbowR = rBezel + 14;
    const stubX = 12;
    const marginX = 24;
    const minY = 26;
    const maxY = size.h - 72;
    const minGap = 23;

    const makeSide = (side: "left" | "right") => {
      const items = sourceArcs
        .filter((a) => (side === "right" ? Math.cos(a.mid) >= 0 : Math.cos(a.mid) < 0))
        .map((seg) => {
          const [ax, ay] = polarToCartesian(cx, cy, anchorR, seg.mid);
          const [ex, ey] = polarToCartesian(cx, cy, elbowR, seg.mid);
          const dotX =
            side === "right"
              ? Math.min(size.w - marginX - 40, cx + elbowR + stubX)
              : Math.max(marginX + 40, cx - elbowR - stubX);
          const countText =
            metric === "bounty"
              ? compactMoney(seg.weakness ? seg.weakness.bounty : seg.cls.bounty)
              : num(seg.weakness ? seg.weakness.count : seg.cls.count);
          const availSideW =
            side === "right"
              ? Math.max(60, size.w - marginX - (dotX + 6))
              : Math.max(60, dotX - 6 - marginX);
          const countPx = (countText.length + 1) * 7.2;
          const maxChars = Math.max(10, Math.floor((availSideW - countPx) / 7.0));
          const rawLabel = focusedClass ? seg.label : `${seg.cls.id} · ${seg.cls.name}`;
          const label =
            rawLabel.length > maxChars ? rawLabel.slice(0, maxChars - 1).trimEnd() + "..." : rawLabel;
          const isSel =
            (selection?.kind === "class" && !seg.weakness && selection.id === seg.cls.id) ||
            (selection?.kind === "weakness" && seg.weakness && selection.name === seg.weakness.name);
          return {
            key: seg.key,
            side,
            anchorX: ax,
            anchorY: ay,
            elbowX: ex,
            elbowY: ey,
            y: Math.max(minY, Math.min(maxY, ey)),
            x: dotX,
            label,
            countText,
            color: seg.color,
            active: Boolean(isSel || hovered?.key === seg.key),
            seg,
          };
        })
        .sort((a, b) => a.y - b.y);

      for (let i = 1; i < items.length; i++) {
        if (items[i].y - items[i - 1].y < minGap) {
          items[i].y = items[i - 1].y + minGap;
        }
      }
      if (items.length && items[items.length - 1].y > maxY) {
        items[items.length - 1].y = maxY;
        for (let i = items.length - 2; i >= 0; i--) {
          if (items[i + 1].y - items[i].y < minGap) {
            items[i].y = items[i + 1].y - minGap;
          }
        }
      }
      return items.filter((it) => it.y >= minY - 4 && it.y <= maxY + 4);
    };

    return [...makeSide("right"), ...makeSide("left")];
  }, [
    focusedClass,
    outerArcs,
    innerArcs,
    rOuter2,
    rBezel,
    cx,
    cy,
    size.w,
    size.h,
    metric,
    selection,
    hovered,
  ]);

  const bezelTicks = useMemo(() => {
    const minor: string[] = [];
    const major: string[] = [];
    for (let i = 0; i < 72; i++) {
      const deg = i * 5;
      const rad = ((deg - 90) * Math.PI) / 180;
      const isMajor = deg % 15 === 0;
      const r0 = isMajor ? rBezel - 8 : rBezel - 4;
      const r1 = rBezel + (deg % 90 === 0 ? 5 : 1);
      const [x0, y0] = polarToCartesian(cx, cy, r0, rad);
      const [x1, y1] = polarToCartesian(cx, cy, r1, rad);
      const seg = `M${x0.toFixed(1)} ${y0.toFixed(1)}L${x1.toFixed(1)} ${y1.toFixed(1)}`;
      if (isMajor) major.push(seg);
      else minor.push(seg);
    }
    return { minor: minor.join(" "), major: major.join(" ") };
  }, [cx, cy, rBezel]);

  const aperture = useMemo(() => {
    if (hovered) {
      const cnt = hovered.weakness ? hovered.weakness.count : hovered.cls.count;
      const bty = hovered.weakness ? hovered.weakness.bounty : hovered.cls.bounty;
      const share = totalMetric > 0 ? hovered.value / totalMetric : 0;
      return {
        eyebrow: hovered.weakness ? `WEAKNESS · ${hovered.cls.id}` : `CLASS · ${hovered.cls.id}`,
        title: hovered.label,
        count: cnt,
        bounty: bty,
        share,
        color: hovered.color,
      };
    }
    if (selection?.kind === "weakness") {
      const gc = graph.classes.find((c) => c.id === selection.classId);
      const wk = gc?.weaknesses.find((w) => w.name === selection.name);
      return {
        eyebrow: `WEAKNESS · ${selection.classId}`,
        title: selection.name,
        count: wk?.count ?? selection.count ?? 0,
        bounty: wk?.bounty ?? selection.bounty ?? 0,
        share: graph.total > 0 ? (wk?.count ?? 0) / graph.total : 0,
        color: classColor(selection.classId, theme),
      };
    }
    if (focusedClass) {
      return {
        eyebrow: `FOCUSED · ${focusedClass.id}`,
        title: focusedClass.name,
        count: focusedClass.count,
        bounty: focusedClass.bounty,
        share: graph.total > 0 ? focusedClass.count / graph.total : 0,
        color: classColor(focusedClass.id, theme),
      };
    }
    return {
      eyebrow: "OPTICAL POLAR RETICLE",
      title: "18 Vulnerability Classes",
      count: graph.total,
      bounty: graph.totalBounty,
      share: 1,
      color: pal.signal,
    };
  }, [hovered, selection, focusedClass, graph, totalMetric, theme, pal.signal]);

  const titleLines = wrapLines(aperture.title, Math.max(14, Math.floor((rAperture * 1.48) / 7.5)), 3);

  const handleArcClick = (seg: ArcSeg) => {
    setHovered(null);
    if (seg.weakness) {
      onSelect({
        kind: "weakness",
        classId: seg.cls.id,
        name: seg.weakness.name,
        count: seg.weakness.count,
        bounty: seg.weakness.bounty,
      });
    } else {
      if (focusedClassId === seg.cls.id) {
        onFocusClass(null);
      } else {
        onFocusClass(seg.cls.id);
      }
      onSelect({ kind: "class", id: seg.cls.id, name: seg.cls.name });
    }
  };

  const handleArcKey = (e: React.KeyboardEvent, seg: ArcSeg) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      handleArcClick(seg);
    }
  };

  return (
    <div ref={wrapRef} className={s.stage}>
      <div className={s.svgWrap}>
        {loading && graph.classes.length === 0 && (
          <div className={s.lensCenterMsg} role="status" aria-live="polite">
            <strong>Calibrating Concentric Optical Polar Reticle...</strong>
            <span>Aggregating 18 vulnerability classes and weakness arcs from local SQLite</span>
          </div>
        )}
        {!loading && error && graph.classes.length === 0 && (
          <div className={`${s.lensCenterMsg} ${s.lensCenterMsgInteractive}`} role="alert">
            <strong style={{ color: "var(--kev)" }}>Optical Polar Error</strong>
            <span>{error}</span>
            {onRetry && (
              <button type="button" className={s.retryBtn} onClick={onRetry}>
                Retry
              </button>
            )}
          </div>
        )}
        <svg
          className={s.svgCanvas}
          viewBox={`0 0 ${size.w} ${size.h}`}
          role="group"
          aria-hidden={tableView}
          aria-label="Boresight Concentric Optical Polar Vulnerability Sunburst"
          onMouseLeave={() => setHovered(null)}
        >
          <defs>
            <radialGradient id="polarApertureGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={aperture.color} stopOpacity="0.14" />
              <stop offset="100%" stopColor={aperture.color} stopOpacity="0" />
            </radialGradient>
          </defs>

          <circle cx={cx} cy={cy} r={rOuter2 + 24} fill="url(#polarApertureGlow)" />

          <circle cx={cx} cy={cy} r={rBezel} fill="none" stroke={pal.line} strokeWidth="1" />
          <circle cx={cx} cy={cy} r={rOuter2 + 3} fill="none" stroke={pal.lineSubtle} strokeWidth="0.9" />
          <path d={bezelTicks.minor} fill="none" stroke={pal.lineHi} strokeWidth="1" strokeOpacity="0.65" />
          <path d={bezelTicks.major} fill="none" stroke={pal.dim} strokeWidth="1.4" strokeOpacity="0.88" />

          <g
            fontFamily="var(--font-mono)"
            fontSize="10"
            fontWeight="600"
            letterSpacing="1.2"
            fill={pal.dim}
            fillOpacity="0.88"
            textAnchor="middle"
            aria-hidden="true"
          >
            <text x={cx} y={cy - rBezel - 11}>
              000°
            </text>
            <text x={cx} y={cy + rBezel + 19}>
              180°
            </text>
            <text x={cx + rBezel + 22} y={cy + 3.5}>
              090°
            </text>
            <text x={cx - rBezel - 22} y={cy + 3.5}>
              270°
            </text>
          </g>

          {/* Inner Ring: 18 Precision-Spaced Class Arcs (keyboard accessible) */}
          <g>
            {innerArcs.map((seg) => {
              const isSel =
                (selection?.kind === "class" && selection.id === seg.cls.id) ||
                focusedClassId === seg.cls.id;
              const isHov = hovered?.key === seg.key || hovered?.cls.id === seg.cls.id;
              const dimmed = hovered && !isHov;
              const d = annularArcPath(cx, cy, rInner1, rOuter1, seg.start, seg.end);
              return (
                <path
                  key={seg.key}
                  d={d}
                  fill={seg.color}
                  fillOpacity={isSel || isHov ? 0.94 : dimmed ? 0.28 : theme === "light" ? 0.84 : 0.72}
                  stroke={isSel ? pal.signal : isHov ? pal.ink : pal.bg}
                  strokeWidth={isSel ? 2 : isHov ? 1.5 : 1}
                  style={{ cursor: "pointer", transition: "fill-opacity 0.14s" }}
                  role="button"
                  tabIndex={tableView ? -1 : 0}
                  aria-pressed={isSel}
                  aria-label={`Class ${seg.cls.id}: ${seg.cls.name}, ${num(seg.cls.count)} reports, ${money(seg.cls.bounty) || "$0"} bounties`}
                  onMouseEnter={() => setHovered(seg)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(seg)}
                  onBlur={() => setHovered(null)}
                  onClick={() => handleArcClick(seg)}
                  onKeyDown={(e) => handleArcKey(e, seg)}
                />
              );
            })}
          </g>

          {/* Outer Ring: Proportional Weakness Arcs (keyboard accessible) */}
          <g>
            {outerArcs.map((seg) => {
              const isSel = selection?.kind === "weakness" && selection.name === seg.weakness?.name;
              const isHov = hovered?.key === seg.key;
              const isParentHov = hovered && !hovered.weakness && hovered.cls.id === seg.cls.id;
              const dimmed = hovered && !isHov && !isParentHov;
              const d = annularArcPath(
                cx,
                cy,
                rInner2,
                isSel || isHov ? rOuter2 + 4 : rOuter2,
                seg.start,
                seg.end,
              );
              return (
                <path
                  key={seg.key}
                  d={d}
                  fill={seg.color}
                  fillOpacity={isSel || isHov ? 0.98 : isParentHov ? 0.84 : dimmed ? 0.2 : theme === "light" ? 0.68 : 0.56}
                  stroke={isSel ? pal.signal : isHov ? pal.ink : pal.bg}
                  strokeWidth={isSel ? 1.8 : isHov ? 1.4 : 0.8}
                  style={{ cursor: "pointer", transition: "fill-opacity 0.14s" }}
                  role="button"
                  tabIndex={tableView ? -1 : 0}
                  aria-pressed={isSel}
                  aria-label={`Weakness ${seg.label} in ${seg.cls.id}: ${num(seg.weakness?.count ?? 0)} reports`}
                  onMouseEnter={() => setHovered(seg)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(seg)}
                  onBlur={() => setHovered(null)}
                  onClick={() => handleArcClick(seg)}
                  onKeyDown={(e) => handleArcKey(e, seg)}
                />
              );
            })}
          </g>

          {/* Center Optical Aperture */}
          <g>
            <circle
              cx={cx}
              cy={cy}
              r={rAperture}
              fill={pal.panel}
              stroke={pal.line}
              strokeWidth="1.2"
            />
            <circle
              cx={cx}
              cy={cy}
              r={rAperture - 7}
              fill="none"
              stroke={aperture.color}
              strokeOpacity="0.45"
              strokeWidth="1.2"
              strokeDasharray="18 10"
            />
            <path
              d={`M ${cx} ${cy - rAperture} V ${cy - rAperture + 10} M ${cx} ${cy + rAperture - 10} V ${cy + rAperture} M ${cx - rAperture} ${cy} H ${cx - rAperture + 10} M ${cx + rAperture - 10} ${cy} H ${cx + rAperture}`}
              stroke={pal.dim}
              strokeWidth="1.2"
              strokeOpacity="0.7"
            />

            <text
              x={cx}
              y={cy - rAperture * 0.42}
              textAnchor="middle"
              fontFamily="var(--font-mono)"
              fontSize="9.5"
              fontWeight="600"
              letterSpacing="1.3"
              fill={aperture.color}
            >
              {aperture.eyebrow}
            </text>

            <g
              textAnchor="middle"
              fontFamily="var(--font-sans)"
              fontSize={rAperture > 115 ? "14" : "12"}
              fontWeight="600"
              fill={pal.ink}
            >
              {titleLines.map((ln, idx) => (
                <text
                  key={idx}
                  x={cx}
                  y={cy - (titleLines.length - 1) * 8 + idx * 17 - 12}
                >
                  {ln}
                </text>
              ))}
            </g>

            <text
              x={cx}
              y={cy + 30}
              textAnchor="middle"
              fontFamily="var(--font-mono)"
              fontSize={rAperture > 115 ? "24" : "19"}
              fontWeight="700"
              fill={pal.ink}
            >
              {num(aperture.count)}
            </text>

            <text
              x={cx}
              y={cy + 50}
              textAnchor="middle"
              fontFamily="var(--font-mono)"
              fontSize="10.5"
              fill={pal.dim}
            >
              {aperture.bounty > 0 ? `${money(aperture.bounty)} · ` : ""}
              {pct(aperture.share, 1)} share
            </text>

            {focusedClass && (
              <g
                style={{ cursor: "pointer" }}
                role="button"
                tabIndex={tableView ? -1 : 0}
                aria-label="All 18 classes: step out from focused class"
                onClick={() => {
                  onFocusClass(null);
                  onSelect(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onFocusClass(null);
                    onSelect(null);
                  }
                }}
              >
                <rect
                  x={cx - 64}
                  y={cy + 62}
                  width="128"
                  height="24"
                  rx="4"
                  fill={pal.raise}
                  stroke={pal.signal}
                  strokeWidth="1"
                />
                <text
                  x={cx}
                  y={cy + 77.5}
                  textAnchor="middle"
                  fontFamily="var(--font-mono)"
                  fontSize="10"
                  fontWeight="600"
                  fill={pal.signal}
                >
                  ← ALL 18 CLASSES
                </text>
              </g>
            )}
          </g>

          {/* Zero-Overlap Collision-Resolved Outer Callouts */}
          <g>
            {callouts.map((c) => {
              const isRight = c.side === "right";
              const textX = isRight ? c.x + 6 : c.x - 6;
              return (
                <g
                  key={c.key}
                  style={{ cursor: "pointer" }}
                  role="button"
                  tabIndex={tableView ? -1 : 0}
                  aria-label={`${c.label} (${c.countText})`}
                  onMouseEnter={() => setHovered(c.seg)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(c.seg)}
                  onBlur={() => setHovered(null)}
                  onClick={() => handleArcClick(c.seg)}
                  onKeyDown={(e) => handleArcKey(e, c.seg)}
                >
                  <polyline
                    points={`${c.anchorX.toFixed(1)},${c.anchorY.toFixed(1)} ${c.elbowX.toFixed(1)},${c.y.toFixed(1)} ${c.x.toFixed(1)},${c.y.toFixed(1)}`}
                    fill="none"
                    stroke={c.active ? pal.signal : c.color}
                    strokeOpacity={c.active ? 0.95 : 0.55}
                    strokeWidth={c.active ? 1.4 : 0.95}
                  />
                  <circle cx={c.x} cy={c.y} r={2.4} fill={c.active ? pal.signal : c.color} />
                  <text
                    x={textX}
                    y={c.y + 3.5}
                    textAnchor={isRight ? "start" : "end"}
                    fontFamily="var(--font-mono)"
                    fontSize="10.5"
                    fontWeight={c.active ? "600" : "500"}
                    fill={c.active ? pal.ink : pal.inkSoft}
                  >
                    {c.label}{" "}
                    <tspan fill={c.active ? pal.signal : pal.dim}>{c.countText}</tspan>
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      {tableView && !loading && !error && (
        <div className={s.tableViewWrap} role="region" aria-label="Optical Polar Accessible Data Table">
          <div className={s.tableViewHead}>
            <span>
              {focusedClass ? (
                <>
                  <strong>{focusedClass.id}</strong> · {focusedClass.name} ({num(focusedClass.weaknesses.length)}{" "}
                  weaknesses)
                </>
              ) : (
                <>
                  <strong>{num(innerArcs.length)}</strong> vulnerability classes · {num(graph.total)} reports
                </>
              )}
            </span>
            <span>
              {focusedClass ? (
                <button
                  type="button"
                  className={s.deckTableBtn}
                  onClick={() => {
                    onFocusClass(null);
                    onSelect(null);
                  }}
                >
                  ← All 18 Classes
                </button>
              ) : (
                "Click any row to inspect in Live Intelligence Rail"
              )}
            </span>
          </div>
          <table className={s.deckTable}>
            <thead>
              <tr>
                <th>{focusedClass ? "Weakness" : "Class"}</th>
                <th>Name</th>
                <th>Reports</th>
                <th>Total Bounty</th>
                <th>Share</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {(focusedClass ? outerArcs : innerArcs).map((seg) => {
                const cnt = seg.weakness ? seg.weakness.count : seg.cls.count;
                const bty = seg.weakness ? seg.weakness.bounty : seg.cls.bounty;
                const share = totalMetric > 0 ? seg.value / totalMetric : 0;
                return (
                  <tr key={seg.key} onClick={() => handleArcClick(seg)}>
                    <td className="mono">{seg.weakness ? seg.cls.id : seg.cls.id}</td>
                    <td>{seg.label}</td>
                    <td className="mono">{num(cnt)}</td>
                    <td className="mono">{money(bty) || "$0"}</td>
                    <td className="mono">{pct(share, 1)}</td>
                    <td>
                      <button
                        type="button"
                        className={s.deckTableBtn}
                        onClick={(ev) => {
                          ev.stopPropagation();
                          handleArcClick(seg);
                        }}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Bottom-left Quick Hint & Legend */}
      {!tableView && (
      <div className={s.legendHud}>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "var(--signal)" }} />
          Inner Ring: 18 Classes
        </span>
        <span className={s.legendItem}>
          <span className={s.sevDot} style={{ background: "var(--local)" }} />
          Outer Ring: Weaknesses
        </span>
        <span>
          {focusedClass
            ? `Zoomed into ${focusedClass.id} (${focusedClass.weaknesses.length} ${focusedClass.weaknesses.length === 1 ? "weakness" : "weaknesses"}) · Click inner ring or Esc to step out`
            : "Click any class arc to expand its weaknesses 360°"}
        </span>
      </div>
      )}
    </div>
  );
}
