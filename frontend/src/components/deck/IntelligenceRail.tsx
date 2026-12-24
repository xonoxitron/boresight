import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { getCveDetail, getReportDetail, getReports } from "@/lib/api";
import { buildRailMarkdown, copyText, downloadJson, downloadText } from "@/lib/export";
import { classPath, day, money, num, pct, programPath } from "@/lib/format";
import { useTheme } from "@/lib/ThemeContext";
import { useFocusTrap } from "@/lib/useFocusTrap";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import type { PinArtifactKind } from "@/components/PinToEngagementBtn";
import { SkeletonLines } from "@/components/Skeleton";
import type {
  ChainsResponse,
  CveDetail,
  DeckSelection,
  Graph,
  LateralLinkItem,
  ReportDetail,
  ReportListItem,
  SemanticCluster,
  SemanticNeighborsResponse,
} from "@/lib/types";
import type { AtlasContextSummary } from "@/components/AnalystDrawer";
import { CLASS_PALETTE, SEV_LABELS, classColor, compactMoney, sevColor } from "./palette";
import s from "./deck.module.css";

function lateralHref(item: LateralLinkItem): string {
  if (item.topic) {
    return `/payloads/${encodeURIComponent(item.topic)}${item.source ? `?source=${encodeURIComponent(item.source)}` : ""}`;
  }
  if (item.source) {
    return `/payloads?source=${encodeURIComponent(item.source)}`;
  }
  return "/payloads";
}

function LateralSection({
  attack,
  owasp,
  sigma,
  extra,
}: {
  attack: LateralLinkItem[];
  owasp: LateralLinkItem[];
  sigma: LateralLinkItem[];
  extra?: LateralLinkItem[];
}) {
  const [tab, setTab] = useState<"all" | "attack" | "owasp" | "sigma">("all");

  const combined = useMemo(() => {
    const merged: LateralLinkItem[] = [];
    const seen = new Set<string>();
    const add = (list: LateralLinkItem[]) => {
      for (const item of list) {
        const key = `${item.source}:${item.topic || item.title}`.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push(item);
      }
    };
    if (tab === "all") {
      if (extra?.length) add(extra);
      add(attack.slice(0, 2));
      add(owasp.slice(0, 2));
      add(sigma.slice(0, 2));
    } else if (tab === "attack") {
      add(attack);
      if (extra?.length) add(extra.filter((x) => x.source.toLowerCase().includes("attack") || x.source.toLowerCase().includes("cwe")));
    } else if (tab === "owasp") {
      add(owasp);
      if (extra?.length) add(extra.filter((x) => x.source.toLowerCase().includes("owasp")));
    } else {
      add(sigma);
      if (extra?.length) add(extra.filter((x) => x.source.toLowerCase().includes("sigma")));
    }
    return merged.slice(0, 8);
  }, [tab, attack, owasp, sigma, extra]);

  const totalCount = attack.length + owasp.length + sigma.length + (extra?.length || 0);
  if (totalCount === 0) return null;

  return (
    <div className={s.railSection}>
      <div className={s.railSecHead} data-tone="local">
        <span>Cross-Linked Lateral Intel</span>
        <span>ATT&amp;CK · OWASP · Sigma</span>
      </div>
      <div className={s.lateralTabs} role="group" aria-label="Lateral intelligence filter">
        {(
          [
            ["all", "All"],
            ["attack", `ATT&CK (${attack.length})`],
            ["owasp", `OWASP (${owasp.length})`],
            ["sigma", `Sigma (${sigma.length})`],
          ] as const
        ).map(([k, label]) => (
          <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>
            {label}
          </button>
        ))}
      </div>
      <div className={s.cardList}>
        {combined.length === 0 ? (
          <span className={s.railSub}>No entries in this category for current selection.</span>
        ) : (
          combined.map((item, i) => (
            <Link key={`${item.source}-${item.title}-${i}`} className={s.lateralCard} to={lateralHref(item)}>
              <div className={s.lateralCardHead}>
                <span className={s.lateralSource}>{item.source}</span>
                {typeof item.score === "number" && (
                  <span style={{ color: "var(--dim)" }}>cos {item.score.toFixed(3)}</span>
                )}
              </div>
              <div className={s.lateralCardTitle}>{item.title}</div>
              {item.snippet && <div className={s.lateralCardSnippet}>{item.snippet}</div>}
            </Link>
          ))
        )}
      </div>
    </div>
  );
}

export default function IntelligenceRail({
  selection,
  graph,
  clusters,
  chains,
  neighborsData,
  neighborsLoading,
  onClose,
  onSelect,
  onAnalyze,
}: {
  selection: DeckSelection;
  graph: Graph;
  clusters: SemanticCluster[];
  chains: ChainsResponse | null;
  neighborsData: SemanticNeighborsResponse | null;
  neighborsLoading: boolean;
  onClose: () => void;
  onSelect: (sel: DeckSelection) => void;
  onAnalyze: (ctx: AtlasContextSummary) => void;
}) {
  const { theme } = useTheme();
  const [reportDetail, setReportDetail] = useState<ReportDetail | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [cveDetail, setCveDetail] = useState<CveDetail | null>(null);
  const [cveLoading, setCveLoading] = useState(false);
  const [listSort, setListSort] = useState<"votes" | "bounty" | "new">("votes");
  const [reportsList, setReportsList] = useState<{ key: string; total: number; rows: ReportListItem[] } | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [exportedMd, setExportedMd] = useState(false);
  const [isMobileRail, setIsMobileRail] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(max-width: 960px)").matches
      : false,
  );
  const railRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(max-width: 960px)");
    const update = () => setIsMobileRail(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  useFocusTrap(railRef, Boolean(selection && isMobileRail), onClose);

  const clusterById = useMemo(
    () => new Map(clusters.map((c) => [c.id.toUpperCase(), c])),
    [clusters],
  );
  const graphClassById = useMemo(
    () => new Map(graph.classes.map((c) => [c.id.toUpperCase(), c])),
    [graph.classes],
  );

  // Key detail fetches on primitive IDs (prevents duplicate requests when selection object hydrates)
  const selectedReportId = selection?.kind === "report" ? selection.id : null;
  const selectedCveId = selection?.kind === "cve" ? selection.id : null;

  // Load full report detail with AbortController cleanup
  useEffect(() => {
    if (selectedReportId === null) {
      setReportDetail(null);
      return;
    }
    const ctrl = new AbortController();
    setReportLoading(true);
    getReportDetail(selectedReportId, ctrl.signal)
      .then((d) => {
        if (!ctrl.signal.aborted) setReportDetail(d);
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) setReportDetail(null);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setReportLoading(false);
      });
    return () => ctrl.abort();
  }, [selectedReportId]);

  // Load full CVE detail with AbortController cleanup
  useEffect(() => {
    if (!selectedCveId) {
      setCveDetail(null);
      return;
    }
    const ctrl = new AbortController();
    setCveLoading(true);
    getCveDetail(selectedCveId, ctrl.signal)
      .then((d) => {
        if (!ctrl.signal.aborted) setCveDetail(d);
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) setCveDetail(null);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setCveLoading(false);
      });
    return () => ctrl.abort();
  }, [selectedCveId]);

  // Load filtered H1 reports list for class / weakness / program / lateral / chain_edge
  const listQuery = useMemo(() => {
    if (!selection) return null;
    if (selection.kind === "class") return { key: `cls:${selection.id}:${listSort}`, cls: selection.id };
    if (selection.kind === "weakness") return { key: `wk:${selection.name}:${listSort}`, weakness: selection.name };
    if (selection.kind === "program") return { key: `prog:${selection.name}:${listSort}`, program: selection.name };
    if (selection.kind === "chain_edge") return { key: `edge:${selection.source}:${listSort}`, cls: selection.source };
    if (selection.kind === "lateral" && selection.classId) {
      return { key: `lat:${selection.classId}:${listSort}`, cls: selection.classId };
    }
    return null;
  }, [selection, listSort]);

  useEffect(() => {
    if (!listQuery) return;
    const ctrl = new AbortController();
    getReports(
      {
        cls: listQuery.cls,
        weakness: listQuery.weakness,
        program: listQuery.program,
        sort: listSort,
        limit: 16,
      },
      ctrl.signal,
    )
      .then((res) => {
        if (!ctrl.signal.aborted) setReportsList({ key: listQuery.key, total: res.total, rows: res.rows });
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) setReportsList({ key: listQuery.key, total: 0, rows: [] });
      });
    return () => ctrl.abort();
  }, [listQuery, listSort]);

  if (!selection) return null;

  const activeReports = listQuery && reportsList?.key === listQuery.key ? reportsList : null;

  const currentDossier = buildRailMarkdown({
    selection,
    reportDetail,
    neighbors: neighborsData?.neighbors ?? [],
    cveDetail,
    cluster:
      selection.kind === "class"
        ? (clusterById.get(selection.id.toUpperCase()) ?? null)
        : selection.kind === "weakness"
          ? (clusterById.get(selection.classId.toUpperCase()) ?? null)
          : selection.kind === "report"
            ? (clusterById.get((reportDetail?.class_id || selection.classId || "").toUpperCase()) ?? null)
            : selection.kind === "lateral"
              ? (clusterById.get((selection.classId || "").toUpperCase()) ?? null)
              : null,
  });

  const handleExportDossier = () => {
    if (!currentDossier) return;
    downloadText(currentDossier.filename, currentDossier.content);
    setExportedMd(true);
    window.setTimeout(() => setExportedMd(false), 1600);
  };

  const pinProps: { kind: PinArtifactKind; title: string; refId?: string; defaultProgram?: string } =
    selection.kind === "report"
      ? {
          kind: "report",
          title: `#${selection.id}: ${reportDetail?.title || selection.title || `Report #${selection.id}`}`,
          refId: `report:${selection.id}`,
          defaultProgram: reportDetail?.program_name || reportDetail?.program || selection.program || undefined,
        }
      : selection.kind === "cve"
        ? {
            kind: "cve",
            title: `${selection.id}: ${cveDetail?.name || cveDetail?.title || selection.point?.name || selection.id}`,
            refId: selection.id,
          }
        : selection.kind === "program"
          ? {
              kind: "hunt",
              title: `Program Dossier: ${selection.name}`,
              refId: `program:${selection.name}`,
              defaultProgram: selection.name,
            }
          : selection.kind === "lasso"
            ? {
                kind: "custom",
                title: `Semantic Lasso (${num(selection.points.length)} points)`,
              }
            : selection.kind === "class"
              ? { kind: "custom", title: `Class ${selection.id}: ${selection.name || selection.id}`, refId: `class:${selection.id}` }
              : selection.kind === "weakness"
                ? { kind: "custom", title: `Weakness (${selection.classId}): ${selection.name}`, refId: `weakness:${selection.classId}` }
                : selection.kind === "chain_edge"
                  ? { kind: "custom", title: `Attack Chain: ${selection.source} <-> ${selection.target}`, refId: `chain:${selection.source}-${selection.target}` }
                  : { kind: "custom", title: `${selection.source}: ${selection.title}`, refId: String(selection.id) };

  const exportBtn = (
    <>
      <PinToEngagementBtn
        compact
        kind={pinProps.kind}
        title={pinProps.title}
        refId={pinProps.refId}
        contentMd={currentDossier?.content}
        defaultProgram={pinProps.defaultProgram}
      />
      <button
        type="button"
        className={s.railBtnGhost}
        onClick={handleExportDossier}
        title="Download selected dossier as Markdown (.md)"
      >
        {exportedMd ? "Saved .md" : "Export .md"}
      </button>
    </>
  );

  const renderRailShell = (content: React.ReactNode) => (
    <>
      <div className={s.railBackdrop} onClick={onClose} aria-hidden="true" />
      <aside
        ref={railRef}
        className={s.rail}
        aria-label="Live Intelligence Rail"
        role={isMobileRail ? "dialog" : undefined}
        aria-modal={isMobileRail ? true : undefined}
        tabIndex={isMobileRail ? -1 : undefined}
      >
        {content}
      </aside>
    </>
  );

  const renderReportsSection = (heading: string, showProgram = true) => (
    <div className={s.railSection}>
      <div className={s.railSecHead}>
        <span>
          {heading} {activeReports ? `(${num(activeReports.total)})` : ""}
        </span>
        <div className={s.sortRow}>
          {(
            [
              ["votes", "Votes"],
              ["bounty", "Bounty"],
              ["new", "New"],
            ] as const
          ).map(([k, lbl]) => (
            <button key={k} type="button" aria-pressed={listSort === k} onClick={() => setListSort(k)}>
              {lbl}
            </button>
          ))}
        </div>
      </div>
      {!activeReports ? (
        <SkeletonLines lines={3} compact />
      ) : activeReports.rows.length === 0 ? (
        <span className={s.railSub}>No disclosed reports matched this filter.</span>
      ) : (
        <div className={s.cardList}>
          {activeReports.rows.slice(0, 12).map((r) => (
            <Link key={r.id} to={`/report/${r.id}`} className={s.reportRow}>
              <span className={s.reportRowTitle}>{r.title}</span>
              <span className={s.reportRowMeta}>
                <span>
                  #{r.id}
                  {showProgram && (r.program_name || r.program) ? ` · ${r.program_name || r.program}` : ""}
                  {r.severity && r.severity !== "none" ? ` · ${r.severity}` : ""}
                </span>
                <span>{money(r.bounty) || `${r.votes} votes`}</span>
              </span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );

  // --- 0. LASSO MULTI-SELECT NEIGHBORHOOD ---
  if (selection.kind === "lasso") {
    const pts = selection.points;
    const reports = pts.filter((pt) => pt.kind === 0);
    const lateral = pts.filter((pt) => pt.kind === 1);
    const kevs = pts.filter((pt) => pt.kind === 2);
    const totalBounty = reports.reduce((acc, pt) => acc + (pt.bounty || 0), 0);
    const byClass = new Map<string, number>();
    const progs = new Set<string>();
    for (const pt of pts) {
      byClass.set(pt.clsId, (byClass.get(pt.clsId) || 0) + 1);
      if (pt.kind === 0 && pt.prog) progs.add(pt.prog);
    }
    const classBreakdown = [...byClass.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
    const maxCls = classBreakdown[0]?.[1] || 1;
    const topReports = [...reports]
      .sort((a, b) => (b.bounty || 0) - (a.bounty || 0) || b.votes - a.votes)
      .slice(0, 10);
    const topClassId = classBreakdown[0]?.[0];

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              LASSO NEIGHBORHOOD · {num(pts.length)} PTS
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>Semantic Region Selection</h2>
          <div className={s.railSub}>
            {num(reports.length)} H1 reports · {num(lateral.length)} lateral · {num(kevs.length)} KEV
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() =>
                onAnalyze({
                  label: `Lasso Selection (${num(pts.length)} pts, top ${topClassId || "mixed"}, ${compactMoney(totalBounty)})`,
                  classId: topClassId,
                })
              }
            >
              Analyze Selection
            </button>
            {exportBtn}
            <button
              type="button"
              className={s.railBtnGhost}
              onClick={() => downloadJson(`boresight-lasso-${pts.length}.json`, pts)}
            >
              JSON
            </button>
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b>{num(reports.length)}</b>
              <span>H1 Reports</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="signal">{compactMoney(totalBounty)}</b>
              <span>Combined Bounties</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="kev">{num(kevs.length)}</b>
              <span>CISA KEV CVEs</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">{num(progs.size)}</b>
              <span>Unique Programs</span>
            </div>
          </div>

          {classBreakdown.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Class Breakdown</span>
                <span>Click to focus</span>
              </div>
              <div className={s.cardList}>
                {classBreakdown.map(([cid, cnt]) => (
                  <button
                    key={cid}
                    type="button"
                    className={s.barRow}
                    onClick={() => onSelect({ kind: "class", id: cid, name: CLASS_PALETTE[cid]?.name })}
                  >
                    <div className={s.barRowTop}>
                      <span>{cid} · {CLASS_PALETTE[cid]?.name || cid}</span>
                      <small>{num(cnt)}</small>
                    </div>
                    <div className={s.barTrack}>
                      <div
                        className={s.barFill}
                        style={{
                          width: `${Math.max(4, (cnt / maxCls) * 100)}%`,
                          background: classColor(cid, theme),
                        }}
                      />
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {kevs.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead} data-tone="signal">
                <span>Selected CISA KEV CVEs ({num(kevs.length)})</span>
              </div>
              <div className={s.cardList}>
                {kevs.slice(0, 6).map((k) => (
                  <button
                    key={String(k.id)}
                    type="button"
                    className={s.reportRow}
                    onClick={() => onSelect({ kind: "cve", id: String(k.id) })}
                  >
                    <span className={s.reportRowTitle}>{String(k.id)} · {k.title}</span>
                    <span className={s.reportRowMeta}>
                      <span style={{ color: "var(--kev)" }}>CISA KEV</span>
                      <span>{k.clsId}</span>
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {topReports.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Top Reports in Selection</span>
              </div>
              <div className={s.cardList}>
                {topReports.map((r) => (
                  <button
                    key={String(r.id)}
                    type="button"
                    className={s.reportRow}
                    onClick={() =>
                      onSelect({
                        kind: "report",
                        id: Number(r.id),
                        title: r.title,
                        program: r.prog,
                        classId: r.clsId,
                        x: r.x,
                        y: r.y,
                      })
                    }
                  >
                    <span className={s.reportRowTitle}>{r.title}</span>
                    <span className={s.reportRowMeta}>
                      <span>#{r.id} · {r.prog || "H1"} · {r.clsId}</span>
                      <span>{money(r.bounty) || `${r.votes} votes`}</span>
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </>,
    );
  }

  // --- 1. REPORT SELECTION ---
  if (selection.kind === "report") {
    const cid = (reportDetail?.class_id || selection.classId || "OTHER").toUpperCase();
    const cl = clusterById.get(cid);
    const title = reportDetail?.title || selection.title || `Report #${selection.id}`;
    const prog = reportDetail?.program_name || reportDetail?.program || selection.program || "Unknown";
    const summaryText = (reportDetail?.summary || reportDetail?.body || "").replace(/\s+/g, " ").trim().slice(0, 320);

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              <span className={s.sevDot} style={{ background: classColor(cid, theme) }} />
              REPORT #{selection.id} · {cid}
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>{title}</h2>
          <div className={s.railSub}>
            {prog}
            {reportDetail?.weakness ? ` · ${reportDetail.weakness}` : ""}
            {reportDetail?.disclosed_at ? ` · ${day(reportDetail.disclosed_at)}` : ""}
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() =>
                onAnalyze({
                  label: `Report #${selection.id} (${prog})`,
                  reportId: selection.id,
                  program: prog,
                  classId: cid,
                })
              }
            >
              Analyze in ASMIE
            </button>
            <Link className={s.railBtnGhost} to={`/report/${selection.id}`}>
              Full Write-up →
            </Link>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b data-tone={reportDetail?.severity === "critical" ? "kev" : "signal"}>
                {(reportDetail?.severity || "n/a").toUpperCase()}
              </b>
              <span>Severity{reportDetail?.cvss_score ? ` · CVSS ${reportDetail.cvss_score}` : ""}</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="signal">{money(reportDetail?.bounty) || "$0"}</b>
              <span>Bounty · {num(reportDetail?.votes ?? 0)} votes</span>
            </div>
            <div className={s.kpiCell}>
              <b>{reportDetail?.cwe_id || cl?.top_cwe || "-"}</b>
              <span>CWE Mapping</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">{reportDetail?.substate || "disclosed"}</b>
              <span>Status</span>
            </div>
          </div>

          {reportLoading ? (
            <SkeletonLines lines={3} compact />
          ) : summaryText ? (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Summary Excerpt</span>
              </div>
              <p className={s.railExcerpt}>
                {summaryText}
                {summaryText.length >= 320 ? "..." : ""}
              </p>
            </div>
          ) : null}

          <div className={s.railSection}>
            <div className={s.railSecHead} data-tone="signal">
              <span>Semantic Starburst Neighbors</span>
              <span>{neighborsLoading ? "Querying..." : `${neighborsData?.neighbors.length ?? 0} nearest`}</span>
            </div>
            {neighborsLoading ? (
              <SkeletonLines lines={3} compact />
            ) : neighborsData && neighborsData.neighbors.length > 0 ? (
              <div className={s.cardList}>
                {neighborsData.neighbors.slice(0, 8).map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    className={s.reportRow}
                    onClick={() =>
                      onSelect({
                        kind: "report",
                        id: n.id,
                        title: n.title,
                        program: n.program,
                        classId: n.class_id,
                        x: n.x ?? undefined,
                        y: n.y ?? undefined,
                      })
                    }
                  >
                    <span className={s.reportRowTitle}>{n.title}</span>
                    <span className={s.reportRowMeta}>
                      <span>
                        #{n.id} · {n.program || "H1"}
                        {n.bounty ? ` · ${money(n.bounty)}` : ""}
                      </span>
                      <span className={s.simScore}>cos {n.similarity.toFixed(3)}</span>
                    </span>
                  </button>
                ))}
              </div>
            ) : (
              <span className={s.railSub}>No vector neighbors returned for this report.</span>
            )}
          </div>

          <LateralSection
            attack={cl?.lateral_links.attack ?? []}
            owasp={cl?.lateral_links.owasp ?? []}
            sigma={cl?.lateral_links.sigma ?? []}
            extra={neighborsData?.lateral ?? []}
          />
        </div>
      </>,
    );
  }

  // --- 2. CLASS / CLUSTER SELECTION ---
  if (selection.kind === "class") {
    const cid = selection.id.toUpperCase();
    const cl = clusterById.get(cid);
    const gc = graphClassById.get(cid);
    const displayName = gc?.name || cl?.name || CLASS_PALETTE[cid]?.name || selection.name || cid;
    const count = gc?.count ?? cl?.count ?? 0;
    const bounty = gc?.bounty ?? cl?.bounty ?? 0;
    const corpusTotal = graph.total || clusters.reduce((t, c) => t + c.count, 0) || 1;
    const share = count / corpusTotal;
    const weaks = gc ? [...gc.weaknesses].sort((a, b) => b.count - a.count).slice(0, 8) : [];
    const maxW = weaks[0]?.count || 1;
    const classFixChains =
      chains?.fix_chains.filter((fc) => fc.report_class === cid || fc.ref_class === cid).slice(0, 6) ?? [];
    const chainPartnerCount =
      chains?.class_links.filter((e) => e.source.toUpperCase() === cid || e.target.toUpperCase() === cid).length ?? 0;

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              <span className={s.sevDot} style={{ background: classColor(cid, theme) }} />
              CLASS · {cid}
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>{displayName}</h2>
          <div className={s.railSub}>
            {num(count)} reports ({pct(share, 1)} of corpus)
            {cl?.top_cwe ? ` · Top ${cl.top_cwe}` : ""}
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() => onAnalyze({ label: `${displayName} (${cid})`, classId: cid })}
            >
              Analyze in ASMIE
            </button>
            <Link className={s.railBtnGhost} to={classPath(cid)}>
              Class Page →
            </Link>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b>{num(count)}</b>
              <span>Disclosed Reports</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="signal">{compactMoney(bounty)}</b>
              <span>Total Paid Bounties</span>
            </div>
            <div className={s.kpiCell}>
              <b>{gc ? num(gc.weaknesses.length) : chainPartnerCount > 0 ? num(chainPartnerCount) : money(count > 0 ? bounty / count : 0) || "-"}</b>
              <span>{gc ? "Weakness Subtypes" : chainPartnerCount > 0 ? "Chained Classes" : "Mean Bounty"}</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">{cl?.top_cwe || "-"}</b>
              <span>Primary CWE</span>
            </div>
          </div>

          <LateralSection
            attack={cl?.lateral_links.attack ?? []}
            owasp={cl?.lateral_links.owasp ?? []}
            sigma={cl?.lateral_links.sigma ?? []}
          />

          {weaks.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Top Weaknesses in {cid}</span>
                <span>Click to inspect</span>
              </div>
              <div className={s.cardList}>
                {weaks.map((w) => (
                  <button
                    key={w.name}
                    type="button"
                    className={s.barRow}
                    onClick={() =>
                      onSelect({
                        kind: "weakness",
                        classId: cid,
                        name: w.name,
                        count: w.count,
                        bounty: w.bounty,
                      })
                    }
                  >
                    <div className={s.barRowTop}>
                      <span>{w.name}</span>
                      <small>{num(w.count)}</small>
                    </div>
                    <div className={s.barTrack}>
                      <div
                        className={s.barFill}
                        style={{
                          width: `${Math.max(4, (w.count / maxW) * 100)}%`,
                          background: classColor(cid, theme),
                        }}
                      />
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {classFixChains.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead} data-tone="local">
                <span>Fix-Regression Bypasses</span>
                <span>{classFixChains.length} traced</span>
              </div>
              <div className={s.cardList}>
                {classFixChains.map((fc) => (
                  <Link key={`${fc.report_id}-${fc.ref_id}`} to={`/report/${fc.report_id}`} className={s.reportRow}>
                    <span className={s.reportRowTitle}>{fc.report_title || `Report #${fc.report_id}`}</span>
                    <span className={s.reportRowMeta}>
                      <span style={{ color: "var(--local)" }}>
                        #{fc.report_id} bypasses #{fc.ref_id}
                      </span>
                      <span>{fc.report_program || "H1"}</span>
                    </span>
                  </Link>
                ))}
              </div>
            </div>
          )}

          {renderReportsSection(`Top ${cid} Reports`)}
        </div>
      </>,
    );
  }

  // --- 3. WEAKNESS SELECTION ---
  if (selection.kind === "weakness") {
    const cid = selection.classId.toUpperCase();
    const cl = clusterById.get(cid);
    const gc = graphClassById.get(cid);
    const wInfo = gc?.weaknesses.find((x) => x.name === selection.name);
    const count = selection.count ?? wInfo?.count ?? 0;
    const bounty = selection.bounty ?? wInfo?.bounty ?? 0;

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              <span className={s.sevDot} style={{ background: classColor(cid, theme) }} />
              WEAKNESS · {cid}
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>{selection.name}</h2>
          <div className={s.railSub}>
            Parent class: {gc?.name || cid} · {num(count)} reports
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() =>
                onAnalyze({
                  label: `${cid} -> ${selection.name}`,
                  classId: cid,
                  weakness: selection.name,
                })
              }
            >
              Analyze in ASMIE
            </button>
            <button
              type="button"
              className={s.railBtnGhost}
              onClick={() => onSelect({ kind: "class", id: cid, name: gc?.name })}
            >
              Parent {cid}
            </button>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b>{num(count)}</b>
              <span>Reports</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="signal">{compactMoney(bounty)}</b>
              <span>Bounty Pool</span>
            </div>
          </div>

          <LateralSection
            attack={cl?.lateral_links.attack ?? []}
            owasp={cl?.lateral_links.owasp ?? []}
            sigma={cl?.lateral_links.sigma ?? []}
          />

          {renderReportsSection("Disclosed Reports")}
        </div>
      </>,
    );
  }

  // --- 4. ATTACK CHAIN EDGE SELECTION ---
  if (selection.kind === "chain_edge") {
    const srcId = selection.source.toUpperCase();
    const tgtId = selection.target.toUpperCase();
    const srcCl = clusterById.get(srcId);
    const tgtCl = clusterById.get(tgtId);
    const srcName = graphClassById.get(srcId)?.name || srcId;
    const tgtName = graphClassById.get(tgtId)?.name || tgtId;
    const matchingFix =
      chains?.fix_chains.filter(
        (fc) =>
          (fc.report_class === srcId && fc.ref_class === tgtId) ||
          (fc.report_class === tgtId && fc.ref_class === srcId),
      ) ?? [];

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              ATTACK CHAIN · {srcId} ↔ {tgtId}
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>
            {srcName} + {tgtName}
          </h2>
          <div className={s.railSub}>
            {num(selection.count)} co-occurring reports &amp; cross-class attack chains
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() =>
                onAnalyze({
                  label: `Attack Chain ${srcId} + ${tgtId}`,
                  classId: srcId,
                })
              }
            >
              Analyze Chain in ASMIE
            </button>
            <Link className={s.railBtnGhost} to="/bypasses">
              Bypasses →
            </Link>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b data-tone="signal">{num(selection.count)}</b>
              <span>Co-Occurrences</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">{num(matchingFix.length)}</b>
              <span>Related Bypass Chains</span>
            </div>
          </div>

          <div className={s.railSection}>
            <div className={s.railSecHead}>
              <span>Inspect Chain Endpoints</span>
            </div>
            <div className={s.cardList}>
              <button
                type="button"
                className={s.chainPill}
                onClick={() => onSelect({ kind: "class", id: srcId, name: srcName })}
              >
                <span>
                  <span className={s.sevDot} style={{ background: classColor(srcId, theme), marginRight: 6 }} />
                  {srcId} · {srcName}
                </span>
                <span style={{ color: "var(--dim)" }}>Inspect →</span>
              </button>
              <button
                type="button"
                className={s.chainPill}
                onClick={() => onSelect({ kind: "class", id: tgtId, name: tgtName })}
              >
                <span>
                  <span className={s.sevDot} style={{ background: classColor(tgtId, theme), marginRight: 6 }} />
                  {tgtId} · {tgtName}
                </span>
                <span style={{ color: "var(--dim)" }}>Inspect →</span>
              </button>
            </div>
          </div>

          {matchingFix.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead} data-tone="local">
                <span>Fix-Regression Bypass Write-Ups</span>
              </div>
              <div className={s.cardList}>
                {matchingFix.slice(0, 8).map((fc) => (
                  <Link key={`${fc.report_id}-${fc.ref_id}`} to={`/report/${fc.report_id}`} className={s.reportRow}>
                    <span className={s.reportRowTitle}>{fc.report_title || `Report #${fc.report_id}`}</span>
                    <span className={s.reportRowMeta}>
                      <span style={{ color: "var(--local)" }}>
                        #{fc.report_id} → bypasses #{fc.ref_id}
                      </span>
                      <span>{fc.report_program || "H1"}</span>
                    </span>
                  </Link>
                ))}
              </div>
            </div>
          )}

          <LateralSection
            attack={[...(srcCl?.lateral_links.attack ?? []), ...(tgtCl?.lateral_links.attack ?? [])]}
            owasp={[...(srcCl?.lateral_links.owasp ?? []), ...(tgtCl?.lateral_links.owasp ?? [])]}
            sigma={[...(srcCl?.lateral_links.sigma ?? []), ...(tgtCl?.lateral_links.sigma ?? [])]}
          />

          {renderReportsSection(`Representative ${srcId} Reports`)}
        </div>
      </>,
    );
  }

  // --- 5. PROGRAM SELECTION ---
  if (selection.kind === "program") {
    const row = selection.row;
    const gp = graph.topPrograms.find(
      (p) => p.name.toLowerCase() === selection.name.toLowerCase(),
    );
    const surf = graph.surfaces.find(
      (x) => x.program.toLowerCase() === selection.name.toLowerCase(),
    );
    const sevCounts = row?.sev_counts ?? [0, 0, 0, 0, 0];
    const sevTotal = sevCounts.reduce((a, b) => a + b, 0) || 1;
    const topCls = (row?.top_class || gp?.classes?.[0]?.[0] || "OTHER").toUpperCase();
    const cl = clusterById.get(topCls);
    const progClasses = (row?.classes?.length ? row.classes : gp?.classes ?? []).slice(0, 6);
    const maxProgCls = progClasses[0]?.[1] || 1;

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone="signal">
              PROGRAM PROFILE
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>{selection.name}</h2>
          <div className={s.railSub}>
            Top class: {topCls}
            {row && (row.full_writeups > 0 || row.valid_rate > 0) ? ` · ${pct(row.valid_rate, 0)} valid rate` : " · CSV index"}
            {(row?.subdomains ?? surf?.total ?? 0) > 0
              ? ` · ${num(row?.subdomains ?? surf?.total ?? 0)} subdomains`
              : ""}
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() => onAnalyze({ label: `Program: ${selection.name}`, program: selection.name })}
            >
              Hunt in ASMIE
            </button>
            <Link className={s.railBtnGhost} to={programPath(selection.name)}>
              Program Page →
            </Link>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b>{num(row?.reports ?? gp?.count ?? 0)}</b>
              <span>Reports{row ? ` (${num(row.full_writeups)} full)` : ""}</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="signal">{compactMoney(row?.total_bounty ?? gp?.bounty ?? 0)}</b>
              <span>
                Total Bounty{row?.median_bounty ? ` · med ${money(row.median_bounty)}` : ""}
              </span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">
                {row && (row.full_writeups > 0 || row.valid_rate > 0) ? pct(row.valid_rate, 1) : "CSV"}
              </b>
              <span>Valid Resolution Rate</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone="local">{num(row?.subdomains ?? surf?.total ?? 0)}</b>
              <span>Chaos Subdomains</span>
            </div>
          </div>

          {sevCounts.some((c) => c > 0) && (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Severity Distribution</span>
                <span>Crit {sevCounts[4]} · High {sevCounts[3]}</span>
              </div>
              <div className={s.sevStrip} aria-label="Severity histogram">
                {sevCounts.map((cnt, idx) =>
                  cnt > 0 ? (
                    <div
                      key={idx}
                      style={{ width: `${(cnt / sevTotal) * 100}%`, background: sevColor(idx, theme) }}
                      title={`${SEV_LABELS[idx]}: ${cnt}`}
                    />
                  ) : null,
                )}
              </div>
            </div>
          )}

          {progClasses.length > 0 && (
            <div className={s.railSection}>
              <div className={s.railSecHead}>
                <span>Disclosed Class Footprint</span>
              </div>
              <div className={s.cardList}>
                {progClasses.map(([cid, cnt]) => {
                  const key = cid.toUpperCase();
                  const cname = graphClassById.get(key)?.name || CLASS_PALETTE[key]?.name || key;
                  return (
                    <button
                      key={cid}
                      type="button"
                      className={s.barRow}
                      onClick={() => onSelect({ kind: "class", id: key, name: cname })}
                    >
                      <div className={s.barRowTop}>
                        <span>
                          {key} · {cname}
                        </span>
                        <small>{num(cnt)}</small>
                      </div>
                      <div className={s.barTrack}>
                        <div
                          className={s.barFill}
                          style={{
                            width: `${Math.max(5, (cnt / maxProgCls) * 100)}%`,
                            background: classColor(key, theme),
                          }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          <LateralSection
            attack={cl?.lateral_links.attack ?? []}
            owasp={cl?.lateral_links.owasp ?? []}
            sigma={cl?.lateral_links.sigma ?? []}
          />

          {renderReportsSection(`Top ${selection.name} Reports`, false)}
        </div>
      </>,
    );
  }

  // --- 6. CVE SELECTION ---
  if (selection.kind === "cve") {
    const pt = selection.point;
    const isKev = Boolean(cveDetail?.kev ?? pt?.kev);
    const epss = cveDetail?.epss ?? pt?.epss ?? null;
    const cvss = cveDetail?.cvss ?? pt?.cvss ?? null;
    const product =
      [cveDetail?.vendor, cveDetail?.product].filter(Boolean).join(" / ").replace(/_/g, " ") ||
      pt?.product ||
      "Unclassified product";
    const nucleiCmd = `nuclei -id ${selection.id} -u <target>`;

    return renderRailShell(
      <>
        <div className={s.railHead}>
          <div className={s.railHeadRow}>
            <span className={s.railTypeBadge} data-tone={isKev ? "kev" : "signal"}>
              {isKev ? "CISA KEV · EXPLOITED" : "CVE RECORD"}
            </span>
            <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
              ×
            </button>
          </div>
          <h2 className={s.railTitle}>{cveDetail?.name || cveDetail?.title || pt?.name || selection.id}</h2>
          <div className={s.railSub}>
            {selection.id} · {product}
            {cveDetail?.cwe ? ` · ${cveDetail.cwe}` : ""}
          </div>
          <div className={s.railActions}>
            <button
              type="button"
              className={s.railBtnPrimary}
              onClick={() => onAnalyze({ label: `CVE ${selection.id}`, cveId: selection.id })}
            >
              Analyze in ASMIE
            </button>
            <Link className={s.railBtnGhost} to={`/cve/${encodeURIComponent(selection.id)}`}>
              Full Record →
            </Link>
            {exportBtn}
          </div>
        </div>

        <div className={s.railBody}>
          {isKev && (
            <div className={s.kevBanner}>
              <b>CISA KEV Active Exploitation.</b>
              {cveDetail?.kev_added ? ` Added ${cveDetail.kev_added}.` : ""}
              {cveDetail?.kev_ransomware ? " Linked to ransomware campaigns." : ""}
              {cveDetail?.kev_action ? ` Action: ${cveDetail.kev_action}` : ""}
            </div>
          )}

          <div className={s.kpiGrid}>
            <div className={s.kpiCell}>
              <b data-tone={epss != null && epss >= 0.1 ? "kev" : "signal"}>
                {epss != null ? `${(epss * 100).toFixed(2)}%` : "-"}
              </b>
              <span>EPSS 30-Day Risk</span>
            </div>
            <div className={s.kpiCell}>
              <b>{cvss != null ? cvss.toFixed(1) : "-"}</b>
              <span>CVSS Base Score</span>
            </div>
            <div className={s.kpiCell}>
              <b data-tone={cveDetail?.template || pt?.has_check ? "local" : undefined}>
                {cveDetail?.template || pt?.has_check ? "READY" : "MANUAL"}
              </b>
              <span>Nuclei Verification</span>
            </div>
            <div className={s.kpiCell}>
              <b>{pt?.year || cveDetail?.published?.slice(0, 4) || "-"}</b>
              <span>Publication Year</span>
            </div>
          </div>

          {cveLoading ? (
            <SkeletonLines lines={3} compact />
          ) : (
            <>
              {cveDetail?.description && (
                <div className={s.railSection}>
                  <div className={s.railSecHead}>
                    <span>Advisory Summary</span>
                  </div>
                  <p className={s.railExcerpt}>{cveDetail.description.slice(0, 420)}</p>
                </div>
              )}

              {cveDetail?.template && (
                <div className={s.railSection}>
                  <div className={s.railSecHead} data-tone="local">
                    <span>Nuclei Verification Check</span>
                    <button
                      type="button"
                      className={s.railBtnGhost}
                      style={{ height: 22, padding: "0 7px", fontSize: "0.64rem" }}
                      onClick={() => {
                        copyText(nucleiCmd).catch(() => {});
                        setCopiedCmd(true);
                        setTimeout(() => setCopiedCmd(false), 1400);
                      }}
                    >
                      {copiedCmd ? "Copied ✓" : "Copy CLI"}
                    </button>
                  </div>
                  <pre className={s.railCode}>{nucleiCmd}</pre>
                  {cveDetail.check_summary && (
                    <pre className={s.railCode}>{cveDetail.check_summary.slice(0, 420)}</pre>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </>,
    );
  }

  // --- 7. LATERAL TECHNIQUE SELECTION ---
  const cid = (selection.classId || "OTHER").toUpperCase();
  const cl = clusterById.get(cid);

  return renderRailShell(
    <>
      <div className={s.railHead}>
        <div className={s.railHeadRow}>
          <span className={s.railTypeBadge} data-tone="local">
            LATERAL · {selection.source}
          </span>
          <button type="button" className={s.railClose} onClick={onClose} aria-label="Close rail">
            ×
          </button>
        </div>
        <h2 className={s.railTitle}>{selection.title}</h2>
        <div className={s.railSub}>
          {selection.topic || selection.source}
          {selection.classId ? ` · Mapped to ${cid}` : ""}
        </div>
        <div className={s.railActions}>
          <button
            type="button"
            className={s.railBtnPrimary}
            onClick={() =>
              onAnalyze({
                label: `${selection.source}: ${selection.title}`,
                classId: selection.classId || undefined,
              })
            }
          >
            Analyze in ASMIE
          </button>
          <Link
            className={s.railBtnGhost}
            to={lateralHref({
              title: selection.title,
              source: selection.source,
              topic: selection.topic,
            })}
          >
            Open Passage →
          </Link>
          {exportBtn}
        </div>
      </div>

      <div className={s.railBody}>
        <LateralSection
          attack={cl?.lateral_links.attack ?? []}
          owasp={cl?.lateral_links.owasp ?? []}
          sigma={cl?.lateral_links.sigma ?? []}
        />
        {selection.classId && renderReportsSection(`Related ${cid} H1 Reports`)}
      </div>
    </>,
  );
}
