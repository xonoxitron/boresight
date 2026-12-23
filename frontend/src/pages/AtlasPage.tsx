import type { CSSProperties } from "react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { EMPTY_GRAPH, getChains, getGraph } from "@/lib/api";
import { money, num, plural, programPath, classPath } from "@/lib/format";
import { SEVERITIES, STATUSES, statusLabel } from "@/lib/taxonomy";
import { useSystemHealth } from "@/lib/SystemContext";
import type { ChainsResponse, Graph, Leaf, ReportListItem } from "@/lib/types";
import {
  CVE_DOTS,
  NONE,
  SURFACE_DOTS,
  build,
  ensureDisc,
  placeCore,
} from "@/components/map/layout";
import type { Focus, Lens, Node, WNode } from "@/components/map/layout";
import { namesPerPage, startMap } from "@/components/map/renderer";
import BoresightMark from "@/components/BoresightMark";
import FindModal from "@/components/FindModal";
import AnalystDrawer from "@/components/AnalystDrawer";
import type { AtlasContextSummary } from "@/components/AnalystDrawer";
import CveList from "@/components/CveList";
import HostList from "@/components/HostList";
import s from "./AtlasPage.module.css";

type Listing = { key: string; total: number; rows: ReportListItem[] };

function syncUrl(f: Focus, lens: Lens) {
  const q = new URLSearchParams();
  if (lens !== "classes") q.set("view", lens);
  if (f.prog) q.set("program", f.prog.name);
  if (f.cls?.prog) q.set("program", f.cls.id);
  else if (f.cls) q.set("class", f.cls.id);
  else if (f.group) q.set(lens === "cves" ? "year" : "letter", f.group.id);
  if (f.weak) q.set("weakness", f.weak.name);
  window.history.replaceState(null, "", q.size ? `?${q}` : window.location.pathname);
}

export default function AtlasPage() {
  const navigate = useNavigate();
  const { health } = useSystemHealth();
  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);
  const [chainsData, setChainsData] = useState<ChainsResponse | null>(null);
  const [loadingGraph, setLoadingGraph] = useState(true);
  const [graphErr, setGraphErr] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    Promise.all([getGraph(), getChains()])
      .then(([g, ch]) => {
        if (!live) return;
        setGraph(g);
        setChainsData(ch);
        setGraphErr(null);
      })
      .catch((err) => {
        if (!live) return;
        setGraphErr(err instanceof Error ? err.message : "Backend unavailable");
      })
      .finally(() => {
        if (live) setLoadingGraph(false);
      });
    return () => {
      live = false;
    };
  }, []);

  const model = useMemo(() => build(graph, chainsData), [graph, chainsData]);

  const canvasRef = useRef<HTMLCanvasElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [focus, setFocusState] = useState<Focus>(NONE);
  const focusRef = useRef<Focus>(focus);
  const [lens, setLensState] = useState<Lens>("classes");
  const lensRef = useRef<Lens>("classes");
  const dataVer = useRef(0);
  const footprint = useRef(new Map<WNode, number[]>());
  const [marked, setMarked] = useState(0);
  const [, setTick] = useState(0);
  const [index, setIndex] = useState<"programs" | "weaknesses" | null>(null);
  const [indexFilter, setIndexFilter] = useState("");
  const [colPage, setColPageState] = useState(0);
  const colPageRef = useRef(0);
  const setColPage = (n: number) => {
    colPageRef.current = n;
    setColPageState(n);
  };
  const [finding, setFinding] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const drawerOpenRef = useRef(false);
  useEffect(() => {
    drawerOpenRef.current = drawerOpen;
  }, [drawerOpen]);

  const [coords, setCoords] = useState({ x: 0, y: 0, inside: false });
  const [sort, setSort] = useState("votes");
  const [status, setStatus] = useState("");
  const [list, setList] = useState<Listing | null>(null);
  const wantLeaf = useRef("");

  const show = useCallback((target: Node | null, view?: Lens) => {
    let n = target;
    if (n?.k === "ring") return;
    const here = lensRef.current;
    if (n?.k === "x") {
      const id = `${n.year}-${String(n.month).padStart(2, "0")}`;
      const strip = n.hub.sub?.classes.find((c) => c.id === id)?.weaks.find((w) => w.band === 0);
      if (!strip) return;
      wantLeaf.current = n.id;
      n = strip;
    }
    if (n?.k === "weak" && n.hub) n = n.hub;
    if (n?.k === "prog" && n.hub && (view ?? (here === "cves" ? "programs" : here)) === "programs") {
      n = n.hub;
    }

    const f: Focus = !n
      ? NONE
      : n.k === "cls"
        ? n.dial === "p" || n.dial === "y"
          ? { ...NONE, group: n }
          : { ...NONE, group: n.group ?? null, cls: n }
        : n.k === "weak"
          ? { ...NONE, group: n.cls.group ?? null, cls: n.cls, weak: n }
          : n.k === "leaf"
            ? { ...NONE, group: n.w.cls.group ?? null, cls: n.w.cls, weak: n.w, leaf: n }
            : { ...NONE, prog: n };

    if (f.weak !== focusRef.current.weak) {
      colPageRef.current = 0;
      setColPageState(0);
    }

    const home = !n || n.k === "prog" ? null : n.k === "cls" ? n : n.k === "weak" ? n.cls : n.w.cls;
    const l: Lens =
      view ??
      (!n
        ? here
        : home
          ? home.dial === "c" || home.dial === "y"
            ? "cves"
            : home.dial === "v"
              ? "classes"
              : home.dial === "x"
                ? "chains"
                : "programs"
          : here === "cves"
            ? "programs"
            : here);

    lensRef.current = l;
    setLensState(l);
    focusRef.current = f;
    setFocusState(f);
    setIndex(null);
    syncUrl(f, l);
  }, []);

  const setFocus = useCallback((n: Node | null) => show(n), [show]);
  const setLens = useCallback((l: Lens) => show(null, l), [show]);
  const stepOut = useCallback(() => {
    const f = focusRef.current;
    show(f.leaf ? f.weak : f.weak ? f.cls : f.cls?.group ?? null);
  }, [show]);

  const loadLeaves = useCallback(async (w: WNode) => {
    if (w.loaded || w.loading || w.cls.dial === "x") return;
    w.loading = true;
    try {
      const on = w.cls.dial;
      const hosts = on === "s" && w.plain;
      const url =
        on === "c"
          ? `/api/cve-band?year=${w.cls.id.slice(0, 4)}&month=${Number(w.cls.id.slice(5))}&band=${w.band}&limit=${CVE_DOTS}`
          : hosts
            ? `/api/subdomains?program=${encodeURIComponent(w.cls.id)}&suffix=${encodeURIComponent(w.name)}&limit=${SURFACE_DOTS}`
            : on === "s"
              ? `/api/leaves?program=${encodeURIComponent(w.cls.id)}&class=${encodeURIComponent(w.cid || "")}`
              : `/api/leaves?weakness=${encodeURIComponent(w.name)}`;
      const got = await (await fetch(url)).json();
      const rows: Leaf[] = hosts
        ? (Array.isArray(got.rows) ? got.rows : []).map((h: string) => [h, "", 2, 0, 0, ""])
        : on === "c"
          ? Array.isArray(got.rows)
            ? got.rows
            : []
          : Array.isArray(got)
            ? got
            : [];
      ensureDisc(rows.length);
      w.leaves = rows.map((d, i) => ({ k: "leaf", d, i, w }));
      if (rows.length === w.n) w.sev = rows.map((d) => d[2]).join("");
      w.loaded = true;
      dataVer.current++;
      setTick((t) => t + 1);
    } catch {
      /* retry on next focus */
    } finally {
      w.loading = false;
    }
  }, []);

  useEffect(() => {
    let live = true;
    (async () => {
      if (focus.weak) {
        await loadLeaves(focus.weak);
        const want = wantLeaf.current;
        const found =
          want && live && focusRef.current.weak === focus.weak && !focusRef.current.leaf
            ? focus.weak.leaves.find((l) => l.d[0] === want)
            : null;
        if (want && focus.weak.loaded) wantLeaf.current = "";
        if (found) show(found);
      }
      if (focus.cls?.dial === "v" || focus.cls?.dial === "s") {
        for (const w of focus.cls.weaks) {
          if (!live) return;
          if (!w.plain) await loadLeaves(w);
        }
      }
    })();
    return () => {
      live = false;
    };
  }, [focus.cls, focus.weak, loadLeaves, show]);

  useEffect(() => {
    if (lens !== "cves" || model.core.length || !model.cve.classes.length) return;
    let live = true;
    fetch("/api/cve-core")
      .then((x) => x.json())
      .then((rows) => {
        if (live && Array.isArray(rows)) {
          placeCore(model, rows);
          dataVer.current++;
          setTick((t) => t + 1);
        }
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [lens, model]);

  useEffect(() => {
    footprint.current = new Map();
    dataVer.current++;
    const p = focus.prog;
    if (!p || lens !== "classes") return;
    let live = true;
    fetch(`/api/program-dots?program=${encodeURIComponent(p.name)}`)
      .then((r) => r.json())
      .then((dots: Record<string, number[]>) => {
        if (!live) return;
        const next = new Map<WNode, number[]>();
        let total = 0;
        for (const w of model.weaks) {
          const mine = dots[w.name]?.filter((i) => i < w.n);
          if (mine?.length) {
            next.set(w, mine);
            total += mine.length;
          }
        }
        footprint.current = next;
        dataVer.current++;
        setMarked(total);
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [focus.prog, lens, model]);

  const hub = focus.cls?.prog ? focus.cls : null;
  const filter =
    focus.weak && focus.weak.cls.dial === "v"
      ? `weakness=${encodeURIComponent(focus.weak.name)}`
      : hub && focus.weak?.cid
        ? `program=${encodeURIComponent(hub.id)}&class=${focus.weak.cid}`
        : hub && !focus.weak
          ? `program=${encodeURIComponent(hub.id)}`
          : focus.prog
            ? `program=${encodeURIComponent(focus.prog.name)}`
            : "";
  const listKey = filter ? `${filter}&sort=${sort}${status ? `&status=${status}` : ""}` : "";

  useEffect(() => {
    if (!listKey) return;
    let live = true;
    fetch(`/api/reports?${listKey}&limit=40`)
      .then((r) => r.json())
      .then((j) => {
        if (live) {
          setList({
            key: listKey,
            total: Number(j.total ?? 0),
            rows: Array.isArray(j.rows) ? j.rows : [],
          });
        }
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [listKey]);

  const loadMore = () => {
    if (!list) return;
    fetch(`/api/reports?${listKey}&limit=40&offset=${list.rows.length}`)
      .then((r) => r.json())
      .then((j) =>
        setList((p) =>
          p && p.key === listKey && Array.isArray(j.rows) ? { ...p, rows: [...p.rows, ...j.rows] } : p,
        ),
      )
      .catch(() => {});
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if (e.key === "Escape") {
        if (finding) setFinding(false);
        else if (drawerOpen) setDrawerOpen(false);
        else if (index) setIndex(null);
        else stepOut();
      } else if (typing || e.metaKey || e.ctrlKey || e.altKey) {
        return;
      } else if (e.key === "f" || e.key === "/") {
        e.preventDefault();
        setFinding(true);
      } else if (e.key === "a" || e.key === "A") {
        e.preventDefault();
        setFinding(false);
        setDrawerOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [finding, drawerOpen, index, stepOut]);

  useEffect(() => {
    if (!canvasRef.current || !svgRef.current) return;
    const stop = startMap(
      canvasRef.current,
      svgRef.current,
      model,
      {
        focus: focusRef,
        lens: lensRef,
        colPage: colPageRef,
        dataVer,
        drawerOpen: drawerOpenRef,
        footprint,
      },
      {
        setFocus,
        stepOut,
        open: (path) => navigate(path),
        onCoords: (x, y, inside) => setCoords({ x, y, inside }),
      },
    );

    const q = new URLSearchParams(window.location.search);
    const asked = q.get("view");
    const view: Lens | undefined =
      asked === "programs" || asked === "cves" || asked === "chains" ? asked : undefined;
    const pr = model.progs.find((x) => x.name === q.get("program"));
    const year =
      view === "cves"
        ? model.cve.classes.find((x) => x.id === (q.get("year") || (q.get("class") || "").slice(0, 4)))
        : undefined;
    const c =
      view === "programs"
        ? pr?.hub
        : view === "cves"
          ? year?.sub?.classes.find((x) => x.id === q.get("class"))
          : view === "chains"
            ? model.chains.classes.find((x) => x.id === q.get("class"))
            : model.classes.find((x) => x.id === q.get("class"));
    const wk = c?.weaks.find((x) => x.name === q.get("weakness"));
    const letter =
      view === "programs" ? model.programs.classes.find((x) => x.id === q.get("letter")) : year;
    const start = wk || c || letter || pr || null;
    if (view || start) {
      queueMicrotask(() => show(start, start && start.k !== "prog" ? undefined : view));
    }
    return stop;
  }, [model, setFocus, stepOut, show, navigate]);

  const { group, cls, weak, leaf, prog } = focus;
  const active = !!(cls || prog || group);
  const onCves = lens === "cves";
  const onProg = lens === "programs";
  const onVuln = lens === "classes";
  const onChains = lens === "chains";

  const cveBands = useMemo(
    () =>
      [0, 1, 2, 3, 4].map((b) =>
        graph.cveYears.reduce((t, y) => t + y.months.reduce((u, m) => u + (m[b] || 0), 0), 0),
      ),
    [graph],
  );
  const here = cls?.prog ?? null;
  const biggest = useMemo(() => [...model.classes].sort((a, b) => b.count - a.count)[0], [model]);
  const classById = useMemo(
    () => Object.fromEntries(model.classes.map((c) => [c.id, c])),
    [model],
  );

  // Build dynamic context for the slide-over Local Analyst Drawer
  const atlasContext = useMemo<AtlasContextSummary | null>(() => {
    if (leaf) {
      if (onCves) return { label: `CVE ${leaf.d[0]}`, cveId: String(leaf.d[0]) };
      if (typeof leaf.d[0] === "number") {
        return {
          label: `Report #${leaf.d[0]} (${leaf.d[5] || cls?.name || "H1"})`,
          reportId: leaf.d[0],
          program: leaf.d[5] || undefined,
          classId: cls?.id,
        };
      }
    }
    if (prog) return { label: `Program: ${prog.name}`, program: prog.name };
    if (here) return { label: `Program: ${here.name}`, program: here.name };
    if (weak && onVuln) {
      return {
        label: `${cls?.name || ""} → ${weak.name}`,
        classId: cls?.id,
        weakness: weak.name,
      };
    }
    if (cls && (onVuln || onChains)) {
      return {
        label: `${cls.name} (${cls.id})${onChains ? " Attack Chains" : ""}`,
        classId: cls.id,
      };
    }
    return null;
  }, [leaf, prog, here, weak, cls, onCves, onVuln, onChains]);

  const rowMeta = (r: ReportListItem, withProgram = true) =>
    [
      r.substate && r.substate !== "resolved" ? statusLabel(r.substate) : null,
      withProgram ? r.program_name || r.program : null,
      r.severity && r.severity !== "none" ? r.severity : null,
      money(r.bounty),
      r.votes ? `${r.votes} votes` : null,
    ]
      .filter(Boolean)
      .join(" · ");

  const renderReports = (withProgram: boolean) => (
    <>
      <div className={s.sorts} role="group" aria-label="Sort reports">
        {[
          ["votes", "Most upvoted"],
          ["bounty", "Biggest bounty"],
          ["new", "Newest"],
        ].map(([k, label]) => (
          <button key={k} type="button" aria-pressed={sort === k} onClick={() => setSort(k)}>
            {label}
          </button>
        ))}
      </div>
      <div className={`${s.sorts} ${s.statuses}`} role="group" aria-label="Filter by status">
        {([["", "All"], ...STATUSES.slice(0, 4)] as [string, string][]).map(([k, label]) => (
          <button key={k} type="button" aria-pressed={status === k} onClick={() => setStatus(k)}>
            {label}
          </button>
        ))}
      </div>
      {list?.key === listKey ? (
        <>
          {list.rows.length === 0 && <p className={s.note}>No reports with this status here.</p>}
          {list.rows.map((r) => (
            <Link key={r.id} className={s.report} to={`/report/${r.id}`}>
              <span>{r.title}</span>
              <small>
                {[withProgram ? null : r.weakness, rowMeta(r, withProgram)]
                  .filter(Boolean)
                  .join(" · ")}
              </small>
            </Link>
          ))}
          {list.rows.length < list.total && (
            <button type="button" className={s.more} onClick={loadMore}>
              Show more ({num(list.total - list.rows.length)} left)
            </button>
          )}
        </>
      ) : (
        <p className={s.note}>Loading reports…</p>
      )}
    </>
  );

  // Filtered fix-regression chains for selected class in Attack-Chains view
  const clsFixChains = useMemo(() => {
    if (!onChains || !cls || !chainsData) return [];
    return chainsData.fix_chains
      .filter((fc) => fc.report_class === cls.id || fc.ref_class === cls.id)
      .slice(0, 20);
  }, [onChains, cls, chainsData]);

  const clsDupClusters = useMemo(() => {
    if (!onChains || !cls || !chainsData) return [];
    return chainsData.duplicate_clusters
      .filter((dc) => !dc.class_id || dc.class_id === cls.id)
      .slice(0, 12);
  }, [onChains, cls, chainsData]);

  const padCoord = (v: number) => (v < 0 ? "-" : "") + String(Math.abs(v)).padStart(4, "0");
  const isaLabel = health?.asmie?.isa?.replace(/^x86_64-/, "").toUpperCase() || "AVX2-FMA";
  const asmieVer = health?.asmie?.version || "v0.4.0";

  return (
    <div className={s.root}>
      <canvas
        ref={canvasRef}
        className={s.canvas}
        aria-label="Boresight radial-dial vulnerability atlas"
      />
      <svg ref={svgRef} className={s.labels} aria-hidden="true" />
      <span className={`${s.corner} ${s.tl}`} />
      <span className={`${s.corner} ${s.tr}`} />
      <span className={`${s.corner} ${s.bl}`} />
      <span className={`${s.corner} ${s.br}`} />

      <header className={s.top}>
        <nav className={s.crumbs} aria-label="Atlas views and position">
          {!active && !index && (
            <span className={s.lens} role="group" aria-label="Atlas lens">
              <button type="button" aria-pressed={onVuln} onClick={() => setLens("classes")}>
                Vulnerabilities
              </button>
              <button type="button" aria-pressed={onProg} onClick={() => setLens("programs")}>
                Programs
              </button>
              <button type="button" aria-pressed={onCves} onClick={() => setLens("cves")}>
                CVEs
              </button>
              <button type="button" aria-pressed={onChains} onClick={() => setLens("chains")}>
                Attack Chains
              </button>
            </span>
          )}
          {active && (
            <>
              <button type="button" onClick={() => setFocus(null)}>
                {onProg ? "Programs" : onCves ? "CVEs" : onChains ? "Attack Chains" : "Atlas"}
              </button>
              <i>/</i>
            </>
          )}
          {group && (
            <>
              {cls ? (
                <button type="button" onClick={() => setFocus(group)}>
                  {group.id}
                </button>
              ) : (
                <b>{group.id}</b>
              )}
              {cls && <i>/</i>}
            </>
          )}
          {prog && <b>{prog.name}</b>}
          {cls &&
            (weak ? (
              <button type="button" onClick={() => setFocus(cls)}>
                {cls.name}
              </button>
            ) : (
              <b>{cls.name}</b>
            ))}
          {weak && (
            <>
              <i>/</i>
              {leaf ? (
                <button type="button" onClick={() => setFocus(weak)}>
                  {onVuln ? weak.tag : weak.name}
                </button>
              ) : (
                <b>{onVuln ? weak.tag : weak.name}</b>
              )}
            </>
          )}
          {leaf && !(onProg && weak?.plain) && (
            <>
              <i>/</i>
              <b>
                {typeof leaf.d[0] === "number" ? "#" : ""}
                {leaf.d[0]}
              </b>
            </>
          )}
        </nav>

        <div className={s.brand}>
          <BoresightMark size={24} />
          BORESIGHT
        </div>

        <div className={s.keys}>
          {(active || index) && (
            <button
              type="button"
              className={s.key}
              onClick={() => (index ? setIndex(null) : stepOut())}
            >
              Back <kbd>Esc</kbd>
            </button>
          )}
          <button type="button" className={s.key} onClick={() => setFinding(true)}>
            Find <kbd>F</kbd>
          </button>
          <button
            type="button"
            className={`${s.key} ${s.primary}`}
            aria-pressed={drawerOpen}
            onClick={() => setDrawerOpen((v) => !v)}
          >
            Analyst <kbd>A</kbd>
          </button>
          <Link className={s.key} to="/analyst">
            Workbench
          </Link>
          <Link className={s.key} to="/triage">
            Triage
          </Link>
        </div>
      </header>

      {loadingGraph && (
        <div className={s.loadingOverlay}>
          <BoresightMark size={36} />
          <span>Calibrating local Boresight radial atlas…</span>
        </div>
      )}

      {!loadingGraph && graph.total === 0 ? (
        <section className={s.empty}>
          <h1>{graphErr ? "Local Boresight API offline." : "No reports indexed in local SQLite yet."}</h1>
          <p>
            {graphErr ? (
              <>
                Start the local server with <code>boresight serve</code> on{" "}
                <code>127.0.0.1:8787</code>. ({graphErr})
              </>
            ) : (
              <>
                Run <code>python3.12 scripts/boresight_ingest.py</code> to sync HackerOne disclosures,
                PayloadsAllTheThings, CISA KEV, FIRST EPSS, and sparse Nuclei CVEs into{" "}
                <code>data/boresight.db</code>.
              </>
            )}
          </p>
          <p className={s.links}>
            <Link to="/system">System Console</Link> · <Link to="/analyst">Local Workbench</Link> ·{" "}
            <Link to="/triage">Triage</Link>
          </p>
        </section>
      ) : (
        !loadingGraph && (
          <section className={`${s.hero} ${active || drawerOpen ? s.gone : ""}`} aria-hidden={active || drawerOpen}>
            <h1>
              {onProg
                ? "Every program, and its disclosed attack surface."
                : onCves
                  ? "Every CVE, with CISA KEV exploited in crimson."
                  : onChains
                    ? "Cross-class attack chains & fix-regression bypasses."
                    : "Every disclosed bug, zeroed to bare metal."}
            </h1>
            <p>
              {onProg
                ? `${num(graph.programs)} programs with disclosed reports, ${num(graph.surfaces.length)} with Chaos subdomains mapped. Click any letter or logo to inspect its dial.`
                : onCves
                  ? `${num(model.cveTotal)} registered CVEs, ${num(model.cveHot)} CISA KEV. Open a year, then a month, to inspect EPSS bands and Nuclei checks.`
                  : onChains
                    ? `${num(model.chainTotalEdges)} cross-class co-occurrence chords and ${num(model.chainFixCount)} fix-regression bypass chains. Click any class to trace its chain web.`
                    : `${num(graph.total)} disclosed HackerOne reports (${num(graph.withBody)} full write-ups) across ${num(graph.programs)} programs — 100% local on ASMIE.`}
            </p>
            <p className={s.act}>
              <button
                type="button"
                className={s.link}
                tabIndex={active ? -1 : 0}
                onClick={() =>
                  setFocus(
                    onProg
                      ? model.progs[0] ?? null
                      : onCves
                        ? model.cve.classes[model.cve.classes.length - 1] ?? null
                        : onChains
                          ? model.chains.classes[0] ?? null
                          : biggest ?? null,
                  )
                }
              >
                {onProg
                  ? "Open top program"
                  : onCves
                    ? "Open latest year"
                    : onChains
                      ? "Inspect lead chain"
                      : "Explore lead class"}
              </button>{" "}
              ·{" "}
              <button
                type="button"
                className={s.link}
                tabIndex={active ? -1 : 0}
                onClick={() => setFinding(true)}
              >
                hybrid search
              </button>{" "}
              ·{" "}
              <button
                type="button"
                className={s.link}
                tabIndex={active ? -1 : 0}
                onClick={() => setDrawerOpen(true)}
              >
                ask ASMIE
              </button>
            </p>
            <p className={s.links}>
              <Link to="/analyst">Analyst</Link>
              <Link to="/triage">Triage</Link>
              <Link to="/browse">Browse</Link>
              <Link to="/bypasses">Bypasses</Link>
              <Link to="/payloads">Payloads</Link>
              <Link to="/cves">CVEs</Link>
              <Link to="/system">System</Link>
            </p>
          </section>
        )
      )}

      {/* Bottom-left coordinate & bare-metal attestation strip */}
      <div className={s.hudBar}>
        <span className={s.coords}>
          x {padCoord(coords.x)} y {padCoord(coords.y)}
        </span>
        <Link to="/system" className={s.localPill} title="Open Bare-Metal System Console">
          <span className={s.localDot} />
          LOCAL · ASMIE {asmieVer} · {isaLabel} · 0 CLOUD
        </Link>
      </div>

      {!loadingGraph && graph.total > 0 && (
        <div
          className={`${s.stats} ${active || index || drawerOpen ? s.gone : ""}`}
          style={{ "--n": onVuln ? 5 : 4 } as CSSProperties}
        >
          {onProg ? (
            <>
              <button
                type="button"
                className={s.stat}
                onClick={() => {
                  setIndexFilter("");
                  setIndex("programs");
                }}
              >
                <b>{num(graph.programs)}</b>
                <span>programs</span>
              </button>
              <div className={s.stat}>
                <b>{num(graph.total)}</b>
                <span>reports</span>
              </div>
              <div className={s.stat}>
                <b>{num(graph.surfaces.length)}</b>
                <span>with subdomains</span>
              </div>
              <div className={s.stat}>
                <b>{num(graph.surfaces.reduce((t, x) => t + x.total, 0))}</b>
                <span>subdomains</span>
              </div>
            </>
          ) : onCves ? (
            <>
              <div className={s.stat}>
                <b>{num(model.cveTotal)}</b>
                <span>registered CVEs</span>
              </div>
              <div className={s.stat}>
                <b className={s.red}>{num(model.cveHot)}</b>
                <span>CISA KEV</span>
              </div>
              <div className={s.stat}>
                <b>{num(cveBands[1])}</b>
                <span>Nuclei checks</span>
              </div>
              <div className={s.stat}>
                <b>{num(cveBands[2])}</b>
                <span>EPSS &gt;= 10%</span>
              </div>
            </>
          ) : onChains ? (
            <>
              <div className={s.stat}>
                <b>{num(model.chainTotalEdges)}</b>
                <span>class chords</span>
              </div>
              <div className={s.stat}>
                <b className={s.green}>{num(chainsData?.total_refs ?? 0)}</b>
                <span>fix-bypass refs</span>
              </div>
              <div className={s.stat}>
                <b>{num(chainsData?.total_duplicates ?? 0)}</b>
                <span>dup clusters</span>
              </div>
              <div className={s.stat}>
                <b>{num(model.chains.classes.length)}</b>
                <span>active classes</span>
              </div>
            </>
          ) : (
            <>
              <div className={s.stat}>
                <b>{num(graph.total)}</b>
                <span>reports</span>
              </div>
              <div className={s.stat}>
                <b>{num(graph.classes.length)}</b>
                <span>classes</span>
              </div>
              <button
                type="button"
                className={s.stat}
                onClick={() => {
                  setIndexFilter("");
                  setIndex("weaknesses");
                }}
              >
                <b>{num(graph.weaknessCount)}</b>
                <span>weaknesses</span>
              </button>
              <button
                type="button"
                className={s.stat}
                onClick={() => {
                  setIndexFilter("");
                  setIndex("programs");
                }}
              >
                <b>{num(graph.programs)}</b>
                <span>programs</span>
              </button>
              <div className={s.stat}>
                <b>{money(graph.totalBounty) || "—"}</b>
                <span>bounties</span>
              </div>
            </>
          )}
          <p>
            {onCves
              ? "Each key is a year, each strip a month (crimson = KEV). Inner clusters are KEV CVEs: click one or drill into a year."
              : onProg
                ? "Each hub is a letter; rotating inner rings hold program logos. Click any program for its report + Chaos subdomain dial."
                : onChains
                  ? "Central chords show vulnerability classes co-occurring in real disclosures; emerald arcs highlight verified fix-regression bypasses."
                  : "Inner ring: 18 vulnerability classes. Outer strips: weaknesses (dots colored by severity). Click a weakness to bloom its sunflower disc."}
          </p>
        </div>
      )}

      {/* Contextual right inspector panel (yields cleanly when Local Analyst Drawer is open) */}
      <aside
        className={`${s.panel} ${(active || index) && !drawerOpen ? s.open : ""}`}
        aria-hidden={(!active && !index) || drawerOpen}
      >
        {index === "programs" && !active && (
          <>
            <p className={s.tag}>Program Directory</p>
            <h2>{num(model.progs.length)} programs</h2>
            <p className={s.figure}>Sorted by disclosed report volume</p>
            <input
              className={s.filter}
              value={indexFilter}
              onChange={(e) => setIndexFilter(e.target.value)}
              placeholder="Filter program name…"
              aria-label="Filter programs"
            />
            {model.progs
              .filter((p) => p.name.toLowerCase().includes(indexFilter.trim().toLowerCase()))
              .map((p) => (
                <button key={p.name} type="button" className={s.row} onClick={() => setFocus(p)}>
                  <span className={s.withIcon}>
                    {p.logo ? <img src={p.logo} alt="" width={20} height={20} loading="lazy" /> : <i />}
                    {p.name}
                  </span>
                  <small>{num(p.count)}</small>
                </button>
              ))}
          </>
        )}

        {index === "weaknesses" && !active && (
          <>
            <p className={s.tag}>Weakness Taxonomy</p>
            <h2>{num(graph.weaknessCount)} weaknesses</h2>
            <p className={s.figure}>Grouped across {num(model.classes.length)} classes</p>
            {model.classes.map((c) => (
              <div key={c.id}>
                <h3>
                  {c.name} · {num(c.count)}
                </h3>
                {[...c.weaks]
                  .sort((a, b) => b.count - a.count)
                  .map((w) => (
                    <button key={w.name} type="button" className={s.row} onClick={() => setFocus(w)}>
                      <span>{w.name}</span>
                      <small>{num(w.count)}</small>
                    </button>
                  ))}
              </div>
            ))}
          </>
        )}

        {/* Attack-Chains Inspector */}
        {onChains && cls && (
          <>
            <p className={s.tag}>Attack-Chain Hub · {cls.id}</p>
            <h2>{cls.name}</h2>
            <p className={s.figure}>
              {plural(cls.shared.size, "chained partner class")}
              {clsFixChains.length ? ` · ${plural(clsFixChains.length, "fix-regression chain")}` : ""}
            </p>
            <div className={s.actions}>
              <button
                type="button"
                className={s.actAnalyst}
                onClick={() => setDrawerOpen(true)}
              >
                Analyze {cls.id} Chains with ASMIE [A]
              </button>
              <Link className={s.actPrimary} to={classPath(cls.id)}>
                Open {cls.name} Class Page
              </Link>
            </div>
            <h3>Co-occurring Partner Classes</h3>
            {[...cls.shared.entries()]
              .sort((a, b) => b[1] - a[1])
              .map(([partner, count]) => (
                <button
                  key={partner.id}
                  type="button"
                  className={s.row}
                  onClick={() => setFocus(partner)}
                >
                  <span>
                    {cls.id} + {partner.name}
                  </span>
                  <small>{plural(count, "report")}</small>
                </button>
              ))}

            {clsFixChains.length > 0 && (
              <>
                <h3>Fix-Regression &amp; Bypass Chains</h3>
                {clsFixChains.map((fc, i) => (
                  <Link
                    key={`${fc.report_id}-${fc.ref_id}-${i}`}
                    className={s.report}
                    to={`/report/${fc.report_id}`}
                  >
                    <span>
                      #{fc.report_id} → #{fc.ref_id}: {fc.report_title}
                    </span>
                    <small>
                      <em className={s.localTag}>fix bypass</em>
                      {fc.report_program ? ` · ${fc.report_program}` : ""}
                      {fc.ref_title ? ` · bypassed: ${fc.ref_title}` : ""}
                    </small>
                  </Link>
                ))}
              </>
            )}

            {clsDupClusters.length > 0 && (
              <>
                <h3>Duplicate Clusters</h3>
                {clsDupClusters.map((dc) => (
                  <Link key={dc.original_id} className={s.report} to={`/report/${dc.original_id}`}>
                    <span>
                      #{dc.original_id} {dc.original_title || "Original report"}
                    </span>
                    <small>
                      {plural(dc.duplicates.length, "linked duplicate")}
                      {dc.program ? ` · ${dc.program}` : ""}
                    </small>
                  </Link>
                ))}
              </>
            )}
          </>
        )}

        {/* CVE Year / Month / Band / Leaf */}
        {onCves && group && !cls && (
          <>
            <p className={s.tag}>CVEs Published In</p>
            <h2>{group.id}</h2>
            <p className={s.figure}>
              {plural(group.count, "CVE")}
              {group.hot ? ` · ${num(group.hot)} CISA KEV` : ""}
            </p>
            <p className={s.note}>
              12-month clock dial with 5 risk bands: CISA KEV, Nuclei check, EPSS &gt;= 10%, 1–10%,
              and &lt; 1%.
            </p>
            <h3>Months</h3>
            {(group.sub?.classes ?? []).map((c) => (
              <button key={c.id} type="button" className={s.row} onClick={() => setFocus(c)}>
                <span>
                  {c.name}
                  {c.hot ? <em className={s.hot}> · {num(c.hot)} KEV</em> : null}
                </span>
                <small>{num(c.count)}</small>
              </button>
            ))}
          </>
        )}

        {onCves && cls && !weak && (
          <>
            <p className={s.tag}>CVEs Published In</p>
            <h2>
              {cls.name} {group?.id}
            </h2>
            <p className={s.figure}>
              {plural(cls.count, "CVE")}
              {cls.hot ? ` · ${num(cls.hot)} CISA KEV` : ""}
            </p>
            <h3>Risk Bands</h3>
            {[...cls.weaks]
              .sort((a, b) => a.band - b.band)
              .map((w) => (
                <button key={w.name} type="button" className={s.row} onClick={() => setFocus(w)}>
                  <span>{w.name}</span>
                  <small>{num(w.count)}</small>
                </button>
              ))}
          </>
        )}

        {onCves && cls && weak && !leaf && (
          <>
            <p className={s.tag}>
              {cls.name} {group?.id} · {weak.tag}
            </p>
            <h2>{weak.name}</h2>
            <p className={s.figure}>{plural(weak.count, "CVE")}</p>
            {(() => {
              const per = namesPerPage(typeof window === "undefined" ? 900 : window.innerHeight);
              const pages = Math.max(1, Math.ceil(weak.n / per));
              const page = Math.min(colPage, pages - 1);
              return pages > 1 ? (
                <div className={s.pager}>
                  <div>
                    <button type="button" disabled={page === 0} onClick={() => setColPage(page - 1)}>
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={page >= pages - 1}
                      onClick={() => setColPage(page + 1)}
                    >
                      Next
                    </button>
                  </div>
                </div>
              ) : null;
            })()}
            <CveList year={Number(cls.id.slice(0, 4))} month={Number(cls.id.slice(5))} band={weak.band} />
          </>
        )}

        {onCves && cls && weak && leaf && (
          <>
            <p className={s.tag}>{leaf.d[0]}</p>
            <h2 className={s.small}>{leaf.d[1] || "Registered CVE"}</h2>
            <p className={s.figure}>
              {weak.name} · {leaf.d[4]}% EPSS
            </p>
            <div className={s.actions}>
              <Link className={s.actPrimary} to={`/cve/${leaf.d[0]}`}>
                Open CVE Details &amp; Nuclei Check
              </Link>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Analyze {leaf.d[0]} with ASMIE [A]
              </button>
            </div>
          </>
        )}

        {/* Program footprint on Vulnerability Dial */}
        {prog && (
          <>
            <p className={s.tag}>{prog.tag} · Program Footprint</p>
            <h2 className={s.withLogo}>
              {prog.logo && <img src={prog.logo} alt="" width={40} height={40} />}
              {prog.name}
            </h2>
            <p className={s.figure}>
              {plural(prog.count, "disclosed report")}
              {prog.bounty ? ` · ${money(prog.bounty)} paid` : ""}
            </p>
            <p className={s.note}>
              {num(marked || prog.count)} vermilion dots highlight {prog.name}&apos;s reports on the
              dial.{" "}
              <button type="button" className={s.inline} onClick={() => show(prog, "programs")}>
                Open in Programs dial
              </button>
            </p>
            <div className={s.actions}>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Hunt {prog.name} with ASMIE [A]
              </button>
              <Link className={s.actPrimary} to={programPath(prog.name)}>
                Open Full Program Page
              </Link>
            </div>
            <h3>Class Breakdown</h3>
            {prog.all.slice(0, 6).map(
              ([id, n]) =>
                classById[id] && (
                  <button
                    key={id}
                    type="button"
                    className={s.row}
                    onClick={() => setFocus(classById[id])}
                  >
                    <span>{classById[id].name}</span>
                    <small>{num(n)}</small>
                  </button>
                ),
            )}
            <h3>Reports</h3>
            {renderReports(false)}
          </>
        )}

        {/* Programs A-Z Letter / Hub / Class / Subdomains */}
        {onProg && group && !cls && (
          <>
            <p className={s.tag}>Programs · Letter {group.id}</p>
            <h2>{group.id}</h2>
            <p className={s.figure}>
              {plural(group.weaks.length, "program")} · {plural(group.count, "report")}
              {group.bounty ? ` · ${money(group.bounty)}` : ""}
            </p>
            <h3>Programs</h3>
            {(group.sub?.classes ?? []).map((c) => (
              <button key={c.id} type="button" className={s.row} onClick={() => setFocus(c)}>
                <span className={s.withIcon}>
                  {c.prog?.logo ? (
                    <img src={c.prog.logo} alt="" width={20} height={20} loading="lazy" />
                  ) : (
                    <i />
                  )}
                  {c.name}
                </span>
                <small>{num(c.count)}</small>
              </button>
            ))}
          </>
        )}

        {onProg && cls && here && !weak && (
          <>
            <p className={s.tag}>{here.tag} · Program Hub</p>
            <h2 className={s.withLogo}>
              {here.logo && <img src={here.logo} alt="" width={40} height={40} />}
              {cls.name}
            </h2>
            <p className={s.figure}>
              {plural(here.count, "disclosed report")}
              {here.bounty ? ` · ${money(here.bounty)} paid` : ""}
              {here.surface ? ` · ${num(here.surface)} subdomains` : ""}
            </p>
            <div className={s.actions}>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Build Hunting Brief with ASMIE [A]
              </button>
              <button
                type="button"
                className={s.actPrimary}
                onClick={() => show(here, "classes")}
              >
                Overlay {num(here.count)} Reports on Vulnerability Dial
              </button>
              <Link className={`${s.jump} ${s.quiet}`} to={programPath(cls.name)}>
                Open Full Program &amp; SurfaceDial Page
              </Link>
            </div>
            <h3>Reported Classes</h3>
            {cls.weaks
              .filter((w) => w.cid)
              .sort((a, b) => b.count - a.count)
              .map((w) => (
                <button key={w.name} type="button" className={s.row} onClick={() => setFocus(w)}>
                  <span>{w.name}</span>
                  <small>{num(w.count)}</small>
                </button>
              ))}
            {here.surface > 0 && (
              <>
                <h3>Attack Surface (Chaos Subdomains)</h3>
                {cls.weaks
                  .filter((w) => !w.cid)
                  .sort((a, b) => b.count - a.count)
                  .map((w) => (
                    <button key={w.name} type="button" className={s.row} onClick={() => setFocus(w)}>
                      <span>{w.name}</span>
                      <small>{num(w.count)}</small>
                    </button>
                  ))}
                <a
                  className={`${s.jump} ${s.quiet}`}
                  href={`/api/subdomains/download?program=${encodeURIComponent(cls.id)}`}
                  download
                >
                  Download all {num(here.surface)} subdomains (.txt)
                </a>
                <p className={s.note}>
                  Host discovery is not authorization: confirm program scope before testing.
                </p>
              </>
            )}
            <h3>Reports</h3>
            {renderReports(false)}
          </>
        )}

        {onProg && cls && weak && weak.cid && !leaf && (
          <>
            <p className={s.tag}>
              {cls.name} · {weak.tag}
            </p>
            <h2>{weak.name}</h2>
            <p className={s.figure}>
              {plural(weak.count, "report")} to {cls.name}
            </p>
            {classById[weak.cid] && (
              <p className={s.note}>
                <button
                  type="button"
                  className={s.inline}
                  onClick={() => setFocus(classById[weak.cid!])}
                >
                  Open {weak.name} on Vulnerability dial
                </button>
              </p>
            )}
            {renderReports(false)}
          </>
        )}

        {onProg && cls && weak && !weak.cid && (
          <>
            <p className={s.tag}>
              {cls.name} · {weak.tag}
            </p>
            <h2>{leaf ? String(leaf.d[0]) : weak.name}</h2>
            <p className={s.figure}>
              {leaf
                ? `host under ${weak.name}`
                : plural(weak.count, "known subdomain")}
            </p>
            <a
              className={s.jump}
              href={`/api/subdomains/download?program=${encodeURIComponent(cls.id)}&suffix=${encodeURIComponent(weak.name)}`}
              download
            >
              Download {num(weak.count)} subdomains (.txt)
            </a>
            <HostList program={cls.id} suffix={weak.name} />
          </>
        )}

        {/* Vulnerability Dial Class / Weakness / Leaf */}
        {onVuln && cls && !weak && (
          <>
            <p className={s.tag}>{cls.tag} · Vulnerability Class</p>
            <h2>{cls.name}</h2>
            <p className={s.figure}>
              {plural(cls.count, "disclosed report")}
              {cls.bounty ? ` · ${money(cls.bounty)} paid` : ""}
            </p>
            <div className={s.actions}>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Ask ASMIE for {cls.id} Playbook [A]
              </button>
              <Link className={s.actPrimary} to={classPath(cls.id)}>
                Open Full {cls.name} Page
              </Link>
            </div>
            <h3>Weaknesses</h3>
            {[...cls.weaks]
              .sort((a, b) => b.count - a.count)
              .map((w) => (
                <button key={w.name} type="button" className={s.row} onClick={() => setFocus(w)}>
                  <span>{w.name}</span>
                  <small>{num(w.count)}</small>
                </button>
              ))}
            {cls.shared.size > 0 && <h3>Co-occurs With</h3>}
            {[...cls.shared.entries()]
              .sort((a, b) => b[1] - a[1])
              .map(([o, n]) => (
                <button key={o.id} type="button" className={s.row} onClick={() => setFocus(o)}>
                  <span>{o.name}</span>
                  <small>{plural(n, "report")}</small>
                </button>
              ))}
          </>
        )}

        {onVuln && cls && weak && !leaf && (
          <>
            <p className={s.tag}>
              {weak.tag} · {cls.name}
            </p>
            <h2>{weak.name}</h2>
            <p className={s.figure}>
              {plural(weak.count, "disclosed report")}
              {weak.bounty ? ` · ${money(weak.bounty)} paid` : ""}
            </p>
            <div className={s.actions}>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Analyze {weak.name} with ASMIE [A]
              </button>
            </div>
            {(() => {
              const per = namesPerPage(typeof window === "undefined" ? 900 : window.innerHeight);
              const pages = Math.max(1, Math.ceil(weak.n / per));
              const page = Math.min(colPage, pages - 1);
              const from = page * per + 1;
              const to = Math.min(weak.n, from + per - 1);
              return (
                <div className={s.pager}>
                  <p className={s.note}>
                    Phyllotaxis disc shows all {num(weak.n)} reports.{" "}
                    {weak.loaded
                      ? `Flanking columns: ${num(from)}–${num(to)}.`
                      : "Loading titles…"}
                  </p>
                  {pages > 1 && (
                    <div>
                      <button type="button" disabled={page === 0} onClick={() => setColPage(page - 1)}>
                        Previous
                      </button>
                      <button
                        type="button"
                        disabled={page >= pages - 1}
                        onClick={() => setColPage(page + 1)}
                      >
                        Next
                      </button>
                    </div>
                  )}
                </div>
              );
            })()}
            {renderReports(true)}
          </>
        )}

        {(onVuln || (onProg && !!weak?.cid)) && cls && weak && leaf && (
          <>
            <p className={s.tag}>
              Report #{leaf.d[0]}
              {leaf.d[5] ? ` · ${leaf.d[5]}` : ""}
            </p>
            <h2 className={s.small}>{leaf.d[1]}</h2>
            <p className={s.figure}>
              {[
                leaf.d[2] ? SEVERITIES[leaf.d[2]] + " severity" : null,
                money(leaf.d[3]) && money(leaf.d[3]) + " bounty",
                leaf.d[4] ? leaf.d[4] + " votes" : null,
              ]
                .filter(Boolean)
                .join(" · ") || "No severity or bounty listed"}
            </p>
            <p className={s.lead}>
              Filed under {weak.name}. Open the full local report for write-up, CVSS vector, bypass
              chains, and semantic neighbors.
            </p>
            <div className={s.actions}>
              <Link className={s.actPrimary} to={`/report/${leaf.d[0]}`}>
                Read Full Local Report
              </Link>
              <button type="button" className={s.actAnalyst} onClick={() => setDrawerOpen(true)}>
                Analyze #{leaf.d[0]} with ASMIE [A]
              </button>
              <a
                href={`https://hackerone.com/reports/${leaf.d[0]}`}
                target="_blank"
                rel="noopener noreferrer"
              >
                Original disclosure on HackerOne ↗
              </a>
            </div>
          </>
        )}
      </aside>

      {/* Slide-over Local Analyst Drawer directly over the Atlas */}
      <AnalystDrawer
        open={drawerOpen}
        context={atlasContext}
        onClose={() => setDrawerOpen(false)}
      />

      {/* Global Hybrid/Semantic/Lexical Search Modal */}
      {finding && (
        <FindModal
          model={model}
          onPick={(n) => {
            setFocus(n);
            setFinding(false);
          }}
          onClose={() => setFinding(false)}
        />
      )}
    </div>
  );
}
