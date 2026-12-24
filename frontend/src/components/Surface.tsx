import type { CSSProperties } from "react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { authFetch } from "@/lib/api";
import { copyText, downloadText, safeSlug } from "@/lib/export";
import { num } from "@/lib/format";
import s from "./Surface.module.css";

export type SurfaceBranch = { name: string; suffix: string; count: number };

const R1 = 96;
const R0 = 122;
const REACH = 132;

/** Standalone rotating SVG SurfaceDial for Chaos subdomains with full keyboard parity & token auth. */
export default function SurfaceDial({
  program,
  logo,
  total,
  rootCount,
  branches,
}: {
  program: string;
  logo: string | null;
  total: number;
  rootCount: number;
  branches: SurfaceBranch[];
}) {
  const clipId = useId();
  const [sel, setSel] = useState(-1);
  const [hover, setHover] = useState(-1);
  const [q, setQ] = useState("");
  const [typed, setTyped] = useState("");
  const [list, setList] = useState<{ key: string; total: number; rows: string[] } | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [rot, setRot] = useState(0);
  const [copiedHosts, setCopiedHosts] = useState(false);
  const [downloading, setDownloading] = useState<string | null>(null);
  const moreAbortRef = useRef<AbortController | null>(null);

  const spokes = useMemo(() => {
    if (!branches.length) return [];
    const sum = branches.reduce((t, b) => t + Math.sqrt(b.count), 0) || 1;
    const max = Math.max(1, ...branches.map((b) => b.count));
    const widths = branches.map(
      (b) => 360 * (0.45 / branches.length + 0.55 * (Math.sqrt(b.count) / sum)),
    );
    return branches.map((b, i) => {
      const w = widths[i];
      const mid = -90 + widths.slice(0, i).reduce((t, x) => t + x, 0) + w / 2;
      const lines = Math.max(1, Math.min(60, Math.round((w - 1.4) / 1.15)));
      return { ...b, mid, w, lines, len: 26 + (REACH - 26) * Math.sqrt(b.count / max) };
    });
  }, [branches]);

  const choose = (i: number) => {
    setSel(i);
    if (i >= 0 && spokes[i]) {
      setRot((r) => r + ((((180 - spokes[i].mid - r) % 360) + 540) % 360 - 180));
    }
  };

  const suffix = sel >= 0 && branches[sel] ? branches[sel].suffix : "";
  const key = `program=${encodeURIComponent(program)}&suffix=${encodeURIComponent(suffix)}&q=${encodeURIComponent(q)}`;

  useEffect(() => {
    moreAbortRef.current?.abort();
    moreAbortRef.current = null;
    setLoadingMore(false);
    setActionError(null);

    const ctrl = new AbortController();
    authFetch(`/api/subdomains?${key}`, { signal: ctrl.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((j) => {
        if (!ctrl.signal.aborted) {
          setList({ key, total: Number(j.total ?? 0), rows: Array.isArray(j.rows) ? j.rows : [] });
        }
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) {
          setList({ key, total: 0, rows: [] });
          setActionError(err instanceof Error ? `Could not load subdomains (${err.message}).` : "Could not load subdomains.");
        }
      });
    return () => {
      ctrl.abort();
      moreAbortRef.current?.abort();
    };
  }, [key]);

  useEffect(() => {
    const t = setTimeout(() => setQ(typed.trim()), 220);
    return () => clearTimeout(t);
  }, [typed]);

  const more = () => {
    if (!list || loadingMore || list.key !== key) return;
    moreAbortRef.current?.abort();
    const ctrl = new AbortController();
    moreAbortRef.current = ctrl;
    setLoadingMore(true);
    setActionError(null);
    authFetch(`/api/subdomains?${key}&offset=${list.rows.length}`, { signal: ctrl.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((j) => {
        if (ctrl.signal.aborted) return;
        setList((prev) => {
          if (!prev || prev.key !== key || !Array.isArray(j.rows)) return prev;
          const seen = new Set(prev.rows);
          const nextRows = [...prev.rows];
          for (const h of j.rows) {
            const sHost = String(h);
            if (!seen.has(sHost)) {
              seen.add(sHost);
              nextRows.push(sHost);
            }
          }
          return { ...prev, rows: nextRows };
        });
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        setActionError(err instanceof Error ? `Load more failed (${err.message}).` : "Load more failed.");
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoadingMore(false);
      });
  };

  const handleAuthDownload = async (sfx: string) => {
    const url = `/api/subdomains/download?program=${encodeURIComponent(program)}${sfx ? `&suffix=${encodeURIComponent(sfx)}` : ""}`;
    setDownloading(sfx || "all");
    setActionError(null);
    try {
      const res = await authFetch(url);
      if (!res.ok) {
        setActionError(`Download failed (${res.status} ${res.statusText}).`);
        return;
      }
      const txt = await res.text();
      downloadText(
        `boresight-subdomains-${safeSlug(program)}${sfx ? `-${safeSlug(sfx)}` : ""}.txt`,
        txt,
        "text/plain;charset=utf-8",
      );
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Subdomain download failed.");
    } finally {
      setDownloading(null);
    }
  };

  const shown = hover >= 0 ? hover : sel;
  const focus = shown >= 0 ? spokes[shown] : null;
  const ready = list?.key === key;

  return (
    <div className={s.surface}>
      <div className={s.dialBox}>
        <svg
          viewBox="-350 -350 700 700"
          className={s.dial}
          role="group"
          aria-label={`${num(total)} subdomains of ${program}, drawn by domain`}
        >
          <circle r="262" className={s.bezel} />
          <circle r={R0 - 8} className={s.ringLine} />
          <g style={{ transform: `rotate(${rot}deg)` }} className={s.turn}>
            {spokes.map((b, i) => {
              const on = i === shown;
              const flip = Math.cos(((b.mid + rot) * Math.PI) / 180) < 0;
              const tip = 270;
              return (
                <g
                  key={b.suffix}
                  transform={`rotate(${b.mid})`}
                  className={`${s.spoke} ${on ? s.on : ""} ${shown >= 0 && !on ? s.dim : ""}`}
                  style={{ "--i": i } as CSSProperties}
                  role="button"
                  tabIndex={0}
                  aria-pressed={sel === i}
                  aria-label={`${b.suffix}: ${num(b.count)} subdomains`}
                  onMouseEnter={() => setHover(i)}
                  onMouseLeave={() => setHover(-1)}
                  onFocus={() => setHover(i)}
                  onBlur={() => setHover(-1)}
                  onClick={() => choose(sel === i ? -1 : i)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      choose(sel === i ? -1 : i);
                    }
                  }}
                >
                  <path
                    d={`M0 0 C ${R1 * 0.45} 0 ${R1 * 0.55} 0 ${R1} 0`}
                    className={s.link}
                    pathLength={1}
                  />
                  <circle r="1.9" className={s.signal} />
                  {Array.from({ length: b.lines }, (_, k) => {
                    const off = (k - (b.lines - 1) / 2) * 1.15;
                    return (
                      <line
                        key={k}
                        x1={R0}
                        y1="0"
                        x2={R0 + b.len}
                        y2="0"
                        transform={`rotate(${off})`}
                        className={s.line}
                        pathLength={1}
                      />
                    );
                  })}
                  <circle cx={R1} r={on ? 6.5 : 4.2} className={s.node} />
                  <path
                    d={`M${R0 - 4} 0 L${R0 + b.len + 6} 0`}
                    className={s.hit}
                    style={{
                      strokeWidth: Math.max(10, (b.w / 360) * 2 * Math.PI * (R0 + b.len / 2)),
                    }}
                  />
                  {(on || (shown < 0 && b.w > 6.5)) && (
                    <text
                      x={tip}
                      y="0"
                      className={s.label}
                      transform={flip ? `rotate(180 ${tip} 0)` : undefined}
                      textAnchor={flip ? "end" : "start"}
                      dominantBaseline="central"
                    >
                      {b.name.length > 13 && !on ? b.name.slice(0, 12) + "..." : b.name}
                    </text>
                  )}
                </g>
              );
            })}
          </g>
          <g
            className={s.hub}
            role="button"
            tabIndex={0}
            aria-label={`Reset domain filter to all ${num(total)} subdomains of ${program}`}
            onClick={() => choose(-1)}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                choose(-1);
              }
            }}
          >
            <circle r="50" className={s.hubRing} />
            {logo ? (
              <>
                <clipPath id={clipId}>
                  <circle r="30" />
                </clipPath>
                <circle r="30" className={s.hubBack} />
                <image
                  href={logo}
                  x="-30"
                  y="-30"
                  width="60"
                  height="60"
                  clipPath={`url(#${clipId})`}
                  preserveAspectRatio="xMidYMid slice"
                />
              </>
            ) : (
              <circle r="5" className={s.hubDot} />
            )}
          </g>
        </svg>
        <p className={s.readout} aria-live="polite">
          {focus ? (
            <>
              <b>{focus.suffix}</b>
              <span>{num(focus.count)} subdomains under it</span>
            </>
          ) : (
            <>
              <b>{num(total)}</b>
              <span>
                subdomains across {num(rootCount)} root {rootCount === 1 ? "domain" : "domains"}
              </span>
            </>
          )}
        </p>
      </div>

      <div className={s.side}>
        <div className={s.head}>
          <div>
            <b>{sel >= 0 && branches[sel] ? branches[sel].suffix : "All subdomains"}</b>
            <small>{ready ? `${num(list.total)} ${q ? "match" : "hosts"}` : "Loading..."}</small>
          </div>
          {sel >= 0 && (
            <button type="button" onClick={() => choose(-1)}>
              Show all
            </button>
          )}
        </div>
        <input
          className={s.find}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder="Filter hosts: api, staging, admin, dev"
          aria-label="Filter subdomains"
          maxLength={80}
          spellCheck={false}
        />
        {actionError && (
          <p role="alert" style={{ color: "var(--kev)", fontSize: "0.75rem", margin: "6px 0" }}>
            {actionError}
          </p>
        )}
        <ol className={s.hosts} tabIndex={0} aria-label="Matching subdomains">
          {ready && list.rows.map((h) => <li key={h}>{h}</li>)}
          {ready && list.rows.length === 0 && <li className={s.none}>Nothing matches.</li>}
        </ol>
        {ready && list.rows.length < list.total && (
          <button type="button" className={s.more} onClick={more} disabled={loadingMore}>
            {loadingMore ? "Loading more..." : `Show more (${num(list.total - list.rows.length)} left)`}
          </button>
        )}
        <div className={s.get}>
          {ready && list.rows.length > 0 && (
            <button
              type="button"
              onClick={async () => {
                const ok = await copyText(list.rows.join("\n"));
                if (ok) {
                  setCopiedHosts(true);
                  window.setTimeout(() => setCopiedHosts(false), 1600);
                }
              }}
            >
              {copiedHosts ? `Copied ${num(list.rows.length)} hosts` : `Copy visible (${num(list.rows.length)})`}
            </button>
          )}
          <button type="button" onClick={() => handleAuthDownload("")} disabled={downloading === "all"}>
            {downloading === "all" ? "Downloading..." : `Download all ${num(total)} (.txt)`}
          </button>
          {sel >= 0 && branches[sel] && (
            <button
              type="button"
              onClick={() => handleAuthDownload(branches[sel].suffix)}
              disabled={downloading === branches[sel].suffix}
            >
              {downloading === branches[sel].suffix
                ? "Downloading..."
                : `Download ${branches[sel].suffix} (${num(branches[sel].count)})`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
