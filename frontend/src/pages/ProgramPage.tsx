import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars from "@/components/Bars";
import SurfaceDial from "@/components/Surface";
import ReportList, { StatusFilter } from "@/components/ReportList";
import { getGraph, getReports } from "@/lib/api";
import { classPath, money, num } from "@/lib/format";
import type { Graph, ReportListItem } from "@/lib/types";
import p from "@/styles/plain.module.css";

export default function ProgramPage() {
  const { name } = useParams();
  const programName = decodeURIComponent(name || "");
  const [graph, setGraph] = useState<Graph | null>(null);
  const [status, setStatus] = useState("");
  const [reports, setReports] = useState<ReportListItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let live = true;
    getGraph()
      .then((g) => {
        if (live) setGraph(g);
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    let live = true;
    setLoading(true);
    getReports({ program: programName, status: status || undefined, limit: 100 })
      .then((r) => {
        if (live) setReports(r.rows);
      })
      .catch(() => {
        if (live) setReports([]);
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [programName, status]);

  const prog = graph?.topPrograms.find(
    (x) => x.name.toLowerCase() === programName.toLowerCase(),
  );
  const surface = graph?.surfaces.find(
    (x) => x.program.toLowerCase() === (prog?.name || programName).toLowerCase(),
  );
  const displayName = prog?.name || programName;

  return (
    <Sheet here="browse" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / <Link to="/?view=programs">Programs</Link> / {displayName}
      </p>
      <h1>
        {prog?.logo && <img src={prog.logo} alt="" width={46} height={46} />}
        {displayName}
      </h1>

      <div className={p.facts}>
        <div>
          <b>{num(prog?.count ?? reports.length)}</b>
          <span>disclosed reports</span>
        </div>
        {prog && prog.bounty > 0 && (
          <div>
            <b data-signal="">{money(prog.bounty)}</b>
            <span>paid in bounties</span>
          </div>
        )}
        {surface && (
          <div>
            <b data-local="">{num(surface.total)}</b>
            <span>Chaos subdomains</span>
          </div>
        )}
      </div>

      <div className={p.acts}>
        <Link className={p.primary} to={`/?view=programs&program=${encodeURIComponent(displayName)}`}>
          Inspect in Program Matrix
        </Link>
        <Link
          className={p.signal}
          to={`/analyst?program=${encodeURIComponent(displayName)}&prompt=${encodeURIComponent(`Build a hunting brief for ${displayName}: highest-paying bug classes, historical blind spots, bypass patterns, and interesting subdomains.`)}`}
        >
          Hunt {displayName} in Workbench →
        </Link>
        <Link to={`/?view=semantic&program=${encodeURIComponent(displayName)}`}>
          Locate on Semantic Map
        </Link>
      </div>

      {surface && surface.branches.length > 0 && (
        <>
          <h2 data-local="">Attack Surface · {num(surface.total)} Known Subdomains</h2>
          <SurfaceDial
            program={displayName}
            logo={prog?.logo || null}
            total={surface.total}
            rootCount={surface.branches.length}
            branches={surface.branches.map(([bName, suffix, count]) => ({
              name: bName,
              suffix,
              count,
            }))}
          />
          <p className={p.small}>
            Host discovery is not authorization: verify target policy and asset scope before testing.
          </p>
        </>
      )}

      {prog && graph && prog.classes.length > 0 && (
        <>
          <h2>Disclosed Classes on {displayName}</h2>
          <Bars
            rows={prog.classes.flatMap(([cid, count]) => {
              const c = graph.classes.find((x) => x.id === cid);
              return c ? [{ name: c.name, count, href: classPath(cid) }] : [];
            })}
          />
        </>
      )}

      <h2>Most Upvoted Reports</h2>
      <StatusFilter current={status} onChange={setStatus} />
      {loading ? (
        <p style={{ color: "var(--dim)" }}>Loading reports…</p>
      ) : reports.length === 0 ? (
        <div className={p.emptyState}>No reports match this status filter.</div>
      ) : (
        <ReportList rows={reports} showProgram={false} />
      )}
    </Sheet>
  );
}
