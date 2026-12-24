import { useEffect, useMemo, useRef, useState } from "react";
import { money, num, pct } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import type { OpticalTheme } from "@/lib/ThemeContext";
import type { DeckSelection, ProgramMatrixRow } from "@/lib/types";
import { SEV_LABELS, classColor, compactMoney, getOpticalCanvasColors, hexToRgba, sevColor } from "./palette";
import s from "./deck.module.css";

export type ProgramMetric = "reports" | "bounty" | "subdomains";
export type ProgramColorMode = "severity" | "valid_rate" | "class";

export type Rect = { x: number; y: number; w: number; h: number };
export type TreemapTile<T = ProgramMatrixRow> = Rect & { row: T; value: number };

// Bruls-Huizing-van Wijk Squarified Treemap layout (exported for unit testing)
export function squarifyLayout<T>(
  items: { row: T; value: number }[],
  bounds: Rect,
): TreemapTile<T>[] {
  const valid = items.filter((it) => it.value > 0);
  if (!valid.length || bounds.w <= 0 || bounds.h <= 0) return [];
  const totalVal = valid.reduce((acc, it) => acc + it.value, 0);
  const totalArea = bounds.w * bounds.h;
  const scaled = valid.map((it) => ({ ...it, area: (it.value / totalVal) * totalArea }));

  const tiles: TreemapTile<T>[] = [];
  let rx = bounds.x;
  let ry = bounds.y;
  let rw = bounds.w;
  let rh = bounds.h;

  const worstAspect = (rowAreas: number[], shortSide: number): number => {
    if (!rowAreas.length || shortSide <= 0) return Infinity;
    const sum = rowAreas.reduce((a, b) => a + b, 0);
    const maxA = Math.max(...rowAreas);
    const minA = Math.min(...rowAreas);
    const s2 = shortSide * shortSide;
    return Math.max((s2 * maxA) / (sum * sum), (sum * sum) / (s2 * minA));
  };

  let idx = 0;
  while (idx < scaled.length) {
    const horizontal = rw >= rh;
    const shortSide = horizontal ? rh : rw;
    const strip: typeof scaled = [scaled[idx]];
    const stripAreas = [scaled[idx].area];
    let bestWorst = worstAspect(stripAreas, shortSide);
    idx++;

    while (idx < scaled.length) {
      const nextArea = scaled[idx].area;
      const candWorst = worstAspect([...stripAreas, nextArea], shortSide);
      if (candWorst <= bestWorst) {
        strip.push(scaled[idx]);
        stripAreas.push(nextArea);
        bestWorst = candWorst;
        idx++;
      } else {
        break;
      }
    }

    const stripSum = stripAreas.reduce((a, b) => a + b, 0);
    if (horizontal) {
      const stripW = shortSide > 0 ? stripSum / shortSide : 0;
      let cy = ry;
      for (const item of strip) {
        const th = stripW > 0 ? item.area / stripW : 0;
        tiles.push({ row: item.row, value: item.value, x: rx, y: cy, w: stripW, h: th });
        cy += th;
      }
      rx += stripW;
      rw = Math.max(0, rw - stripW);
    } else {
      const stripH = shortSide > 0 ? stripSum / shortSide : 0;
      let cx = rx;
      for (const item of strip) {
        const tw = stripH > 0 ? item.area / stripH : 0;
        tiles.push({ row: item.row, value: item.value, x: cx, y: ry, w: tw, h: stripH });
        cx += tw;
      }
      ry += stripH;
      rh = Math.max(0, rh - stripH);
    }
  }

  return tiles;
}

function tileSurface(
  row: ProgramMatrixRow,
  mode: ProgramColorMode,
  theme: OpticalTheme,
): { bg: string; accent: string } {
  const pal = getOpticalCanvasColors(theme);
  const tintAlpha = theme === "light" ? 0.22 : 0.28;
  if (mode === "class") {
    const col = classColor(row.top_class, theme);
    return {
      bg: `linear-gradient(155deg, ${hexToRgba(col, tintAlpha)} 0%, ${pal.tileBase} 100%)`,
      accent: col,
    };
  }
  if (mode === "valid_rate") {
    const vr = row.valid_rate;
    const col =
      vr >= 0.85
        ? pal.local
        : vr >= 0.65
          ? theme === "light"
            ? "#155E39"
            : "#7ED8A9"
          : vr >= 0.45
            ? pal.amber
            : pal.signal;
    return {
      bg: `linear-gradient(155deg, ${hexToRgba(col, tintAlpha)} 0%, ${pal.tileBase} 100%)`,
      accent: col,
    };
  }
  const sc = row.sev_counts;
  const total = sc.reduce((a, b) => a + b, 0);
  const weighted = total > 0 ? (sc[1] * 1 + sc[2] * 2 + sc[3] * 3 + sc[4] * 4) / total : 1.5;
  const col =
    weighted >= 2.65
      ? pal.kev
      : weighted >= 2.15
        ? pal.signal
        : weighted >= 1.65
          ? pal.amber
          : pal.dim;
  return {
    bg: `linear-gradient(155deg, ${hexToRgba(col, tintAlpha)} 0%, ${pal.tileBase} 100%)`,
    accent: col,
  };
}

export default function ProgramsLens({
  programs,
  loading,
  error,
  metric,
  colorMode,
  searchQuery,
  tableView = false,
  selection,
  onVisibleCount,
  onSelect,
  onRetry,
}: {
  programs: ProgramMatrixRow[];
  loading: boolean;
  error: string | null;
  metric: ProgramMetric;
  colorMode: ProgramColorMode;
  searchQuery: string;
  tableView?: boolean;
  selection: DeckSelection;
  onVisibleCount: (visible: number, total: number) => void;
  onSelect: (sel: DeckSelection) => void;
  onRetry?: () => void;
}) {
  const { theme } = useTheme();
  const innerRef = useRef<HTMLDivElement>(null);
  const [box, setBox] = useState({ w: 960, h: 600 });
  const [hovered, setHovered] = useState<{ row: ProgramMatrixRow; x: number; y: number } | null>(null);

  useEffect(() => {
    const el = innerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const r = entries[0]?.contentRect;
      if (r && r.width > 0 && r.height > 0) {
        setBox({ w: Math.round(r.width), h: Math.round(r.height) });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = q
      ? programs.filter(
          (p) =>
            p.name.toLowerCase().includes(q) ||
            p.handle.toLowerCase().includes(q) ||
            p.top_class.toLowerCase().includes(q),
        )
      : programs;

    const val = (p: ProgramMatrixRow) =>
      metric === "bounty" ? p.total_bounty : metric === "subdomains" ? p.subdomains : p.reports;

    return [...list]
      .filter((p) => val(p) > 0)
      .sort((a, b) => val(b) - val(a))
      .slice(0, 96);
  }, [programs, searchQuery, metric]);

  useEffect(() => {
    onVisibleCount(filtered.length, programs.length);
  }, [filtered.length, programs.length, onVisibleCount]);

  const tiles = useMemo(() => {
    const items = filtered.map((row) => ({
      row,
      value: metric === "bounty" ? row.total_bounty : metric === "subdomains" ? row.subdomains : row.reports,
    }));
    return squarifyLayout(items, { x: 0, y: 0, w: box.w, h: box.h });
  }, [filtered, metric, box]);

  const tipPos = useMemo(() => {
    if (!hovered) return null;
    const tipW = 284;
    const tipH = 148;
    const left = hovered.x + 16 + tipW > box.w ? Math.max(12, hovered.x - tipW - 14) : hovered.x + 16;
    const top = hovered.y + 14 + tipH > box.h ? Math.max(12, hovered.y - tipH - 12) : hovered.y + 14;
    return { left, top };
  }, [hovered, box]);

  return (
    <div className={s.stage}>
      <div className={s.treemapStage}>
        <div
          ref={innerRef}
          className={s.treemapInner}
          onMouseLeave={() => setHovered(null)}
          role="region"
          aria-hidden={tableView}
          aria-label="Program Attack-Surface Squarified Treemap"
        >
          {tiles.map((t) => {
            const surf = tileSurface(t.row, colorMode, theme);
            const isSel =
              selection?.kind === "program" &&
              selection.name.toLowerCase() === t.row.name.toLowerCase();
            const showFull = t.w >= 115 && t.h >= 58;
            const showCompact = t.w >= 58 && t.h >= 34;
            const primaryText =
              metric === "bounty"
                ? compactMoney(t.row.total_bounty)
                : metric === "subdomains"
                  ? `${num(t.row.subdomains)} sub`
                  : `${num(t.row.reports)} rep`;

            return (
              <button
                key={t.row.handle || t.row.name}
                type="button"
                tabIndex={tableView ? -1 : 0}
                className={`${s.tile} ${isSel ? s.tileSelected : ""}`}
                style={{
                  left: t.x,
                  top: t.y,
                  width: Math.max(0, t.w - 2),
                  height: Math.max(0, t.h - 2),
                  background: surf.bg,
                  borderTopColor: isSel ? "var(--signal)" : hexToRgba(surf.accent, 0.72),
                  borderTopWidth: t.h >= 24 ? 2 : 1,
                }}
                aria-label={`${t.row.name}: ${primaryText}, ${pct(t.row.valid_rate, 0)} valid, top class ${t.row.top_class}`}
                onMouseMove={(e) => {
                  const rect = innerRef.current?.getBoundingClientRect();
                  if (!rect) return;
                  setHovered({
                    row: t.row,
                    x: e.clientX - rect.left,
                    y: e.clientY - rect.top,
                  });
                }}
                onFocus={() => {
                  setHovered({
                    row: t.row,
                    x: t.x + t.w * 0.5,
                    y: t.y + t.h * 0.5,
                  });
                }}
                onBlur={() => setHovered(null)}
                onClick={() => onSelect({ kind: "program", name: t.row.name, row: t.row })}
              >
                {showCompact && (
                  <div className={s.tileHead}>
                    <span className={s.tileName}>{t.row.name}</span>
                    {t.w >= 145 && t.h >= 58 && t.row.top_class && (
                      <span className={s.tileClassTag}>{t.row.top_class}</span>
                    )}
                  </div>
                )}
                {showFull ? (
                  <div className={s.tileFoot}>
                    <span>{primaryText}</span>
                    <span className={s.tileSub}>
                      {t.row.total_bounty > 0 && metric !== "bounty"
                        ? compactMoney(t.row.total_bounty)
                        : `${pct(t.row.valid_rate, 0)} valid`}
                    </span>
                  </div>
                ) : showCompact && t.h >= 42 ? (
                  <div className={s.tileFoot}>
                    <span>{primaryText}</span>
                  </div>
                ) : null}
              </button>
            );
          })}

          {hovered && tipPos && (
            <div className={s.tooltip} style={{ left: tipPos.left, top: tipPos.top }}>
              <div className={s.tipTop}>
                <span className={s.tipBadge}>
                  <span className={s.sevDot} style={{ background: classColor(hovered.row.top_class, theme) }} />
                  TOP {hovered.row.top_class}
                </span>
                <span>{pct(hovered.row.valid_rate, 0)} VALID</span>
              </div>
              <div className={s.tipTitle}>{hovered.row.name}</div>
              <div className={s.tipMeta}>
                <span>
                  <strong>{num(hovered.row.reports)}</strong> reports ({num(hovered.row.full_writeups)} full)
                </span>
                {hovered.row.total_bounty > 0 && (
                  <span>
                    <b>{money(hovered.row.total_bounty)}</b>
                    {hovered.row.median_bounty > 0 ? ` (med ${money(hovered.row.median_bounty)})` : ""}
                  </span>
                )}
                {hovered.row.subdomains > 0 && (
                  <span style={{ color: "var(--local)" }}>{num(hovered.row.subdomains)} Chaos subdomains</span>
                )}
              </div>
              {hovered.row.sev_counts.some((c) => c > 0) && (
                <div className={s.sevStrip} style={{ marginTop: 7 }}>
                  {hovered.row.sev_counts.map((cnt, i) => {
                    const tot = hovered.row.sev_counts.reduce((a, b) => a + b, 0) || 1;
                    return cnt > 0 ? (
                      <div
                        key={SEV_LABELS[i]}
                        style={{ width: `${(cnt / tot) * 100}%`, background: sevColor(i, theme) }}
                      />
                    ) : null;
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {tableView && !loading && !error && (
        <div className={s.tableViewWrap} role="region" aria-label="Programs Matrix Accessible Table">
          <div className={s.tableViewHead}>
            <span>
              <strong>{num(filtered.length)}</strong> programs shown (of {num(programs.length)})
            </span>
            <span>Click any program row to inspect in Live Intelligence Rail</span>
          </div>
          <table className={s.deckTable}>
            <thead>
              <tr>
                <th>Program</th>
                <th>Reports</th>
                <th>Total Bounty</th>
                <th>Valid %</th>
                <th>Top Class</th>
                <th>Subdomains</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((row) => (
                <tr
                  key={row.handle || row.name}
                  onClick={() => onSelect({ kind: "program", name: row.name, row })}
                >
                  <td>{row.name}</td>
                  <td className="mono">{num(row.reports)}</td>
                  <td className="mono">{money(row.total_bounty) || "$0"}</td>
                  <td className="mono">{pct(row.valid_rate, 0)}</td>
                  <td className="mono">{row.top_class}</td>
                  <td className="mono">{num(row.subdomains)}</td>
                  <td>
                    <button
                      type="button"
                      className={s.deckTableBtn}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        onSelect({ kind: "program", name: row.name, row });
                      }}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {loading && (
        <div className={s.lensCenterMsg} role="status" aria-live="polite">
          <strong>Loading Program Attack-Surface Matrix...</strong>
        </div>
      )}

      {!loading && error && (
        <div className={`${s.lensCenterMsg} ${s.lensCenterMsgInteractive}`} role="alert">
          <strong style={{ color: "var(--kev)" }}>Program Matrix Error</strong>
          <span>{error}</span>
          {onRetry && (
            <button type="button" className={s.retryBtn} onClick={onRetry}>
              Retry
            </button>
          )}
        </div>
      )}

      {!loading && !error && filtered.length === 0 && (
        <div className={s.lensCenterMsg}>
          <strong>No programs matched &ldquo;{searchQuery}&rdquo;</strong>
          <span>Try clearing the filter or switching metric to Reports</span>
        </div>
      )}

      {!tableView && (
      <div className={s.legendHud}>
        <span className={s.legendItem}>
          Area: <strong style={{ color: "var(--ink)" }}>{metric === "bounty" ? "Total Bounty $" : metric === "subdomains" ? "Chaos Subdomains" : "Disclosed Reports"}</strong>
        </span>
        <span className={s.legendItem}>
          Tint: <strong style={{ color: "var(--ink)" }}>{colorMode === "valid_rate" ? "Valid Rate" : colorMode === "class" ? "Top Vulnerability Class" : "Severity Heat"}</strong>
        </span>
        <span>Click any program tile for breakdown + 1-click profile</span>
      </div>
      )}
    </div>
  );
}
