import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars from "@/components/Bars";
import ReportList, { StatusFilter } from "@/components/ReportList";
import { SkeletonLines, SkeletonRows } from "@/components/Skeleton";
import { getGraph, getReports } from "@/lib/api";
import { classPath, money, num } from "@/lib/format";
import type { Graph, ReportListItem } from "@/lib/types";
import p from "@/styles/plain.module.css";

const PAGE_SIZE = 50;

export default function ClassPage() {
  const { id } = useParams();
  const classId = (id || "").toUpperCase();
  const [graph, setGraph] = useState<Graph | null>(null);
  const [status, setStatus] = useState("");
  const [reports, setReports] = useState<ReportListItem[]>([]);
  const [totalReports, setTotalReports] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    getGraph(ctrl.signal)
      .then((g) => {
        if (!ctrl.signal.aborted) setGraph(g);
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    getReports({ cls: classId, status: status || undefined, offset: 0, limit: PAGE_SIZE }, ctrl.signal)
      .then((r) => {
        if (!ctrl.signal.aborted) {
          setReports(r.rows);
          setTotalReports(r.total);
        }
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) {
          setReports([]);
          setTotalReports(0);
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [classId, status]);

  const handleLoadMore = async () => {
    if (loadingMore || reports.length >= totalReports) return;
    setLoadingMore(true);
    try {
      const r = await getReports({
        cls: classId,
        status: status || undefined,
        offset: reports.length,
        limit: PAGE_SIZE,
      });
      setReports((prev) => {
        const seen = new Set(prev.map((x) => x.id));
        return [...prev, ...r.rows.filter((x) => !seen.has(x.id))];
      });
      setTotalReports(r.total);
    } finally {
      setLoadingMore(false);
    }
  };

  const c = graph?.classes.find((x) => x.id === classId);
  const linked =
    graph && c
      ? graph.links
          .filter(([a, b]) => a === c.id || b === c.id)
          .map(([a, b, k]) => ({
            o: graph.classes.find((x) => x.id === (a === c.id ? b : a)),
            k,
          }))
          .filter((l): l is { o: NonNullable<typeof l.o>; k: number } => Boolean(l.o))
          .sort((a, b) => b.k - a.k)
      : [];

  return (
    <Sheet here="browse" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / <Link to="/browse">Browse</Link> / {c?.name || classId}
      </p>
      <h1>{c?.name || classId}</h1>

      {c ? (
        <>
          <div className={p.facts}>
            <div>
              <b>{num(c.count)}</b>
              <span>disclosed reports</span>
            </div>
            <div>
              <b>{num(c.weaknesses.length)}</b>
              <span>weaknesses</span>
            </div>
            {c.bounty > 0 && (
              <div>
                <b data-signal="">{money(c.bounty)}</b>
                <span>paid in bounties</span>
              </div>
            )}
          </div>
          <div className={p.acts}>
            <Link className={p.primary} to={`/?lens=polar&class=${encodeURIComponent(c.id)}`}>
              Open on Optical Polar
            </Link>
            <Link
              className={p.signal}
              to={`/analyst?prompt=${encodeURIComponent(`Build a practical testing playbook and top bypass techniques for ${c.name} (${c.id}) using disclosed reports.`)}`}
            >
              Build Playbook in Workbench →
            </Link>
            <Link to="/bypasses">Bypass Library</Link>
            <Link to="/payloads">Payloads</Link>
          </div>

          <h2>Weaknesses in {c.name}</h2>
          <Bars
            rows={[...c.weaknesses]
              .sort((a, b) => b.count - a.count)
              .map((w) => ({
                name: w.name,
                count: w.count,
                href: `/?class=${encodeURIComponent(c.id)}&weakness=${encodeURIComponent(w.name)}`,
              }))}
          />

          {linked.length > 0 && (
            <>
              <h2>Chained &amp; Co-occurring Classes</h2>
              <Bars
                rows={linked.map(({ o, k }) => ({
                  name: o.name,
                  count: k,
                  href: classPath(o.id),
                }))}
              />
            </>
          )}
        </>
      ) : graph ? (
        <p style={{ color: "var(--dim)" }}>Class not found in current corpus.</p>
      ) : (
        <SkeletonLines lines={4} />
      )}

      <h2>Most Upvoted {c?.name || classId} Reports</h2>
      <StatusFilter current={status} onChange={setStatus} />
      {loading ? (
        <SkeletonRows rows={6} />
      ) : reports.length === 0 ? (
        <div className={p.emptyState}>No reports match this status filter.</div>
      ) : (
        <>
          <ReportList rows={reports} />
          {reports.length < totalReports && (
            <div className={p.acts} style={{ marginTop: 18 }}>
              <button type="button" disabled={loadingMore} onClick={handleLoadMore}>
                {loadingMore
                  ? "Loading more..."
                  : `Load more (${num(reports.length)} of ${num(totalReports)} shown)`}
              </button>
            </div>
          )}
        </>
      )}
    </Sheet>
  );
}
