import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars from "@/components/Bars";
import ReceiptChip from "@/components/ReceiptChip";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import { SkeletonLines, SkeletonRows } from "@/components/Skeleton";
import SurfaceDial from "@/components/Surface";
import ReportList, { StatusFilter } from "@/components/ReportList";
import Writeup from "@/components/Writeup";
import { getProgramDetail, getReports, runHunt } from "@/lib/api";
import { copyText, downloadJson, downloadText, safeSlug } from "@/lib/export";
import { classPath, money, num } from "@/lib/format";
import { CLASSES } from "@/lib/taxonomy";
import type { HuntResponse, ProgramDetailResponse, ReportListItem } from "@/lib/types";
import p from "@/styles/plain.module.css";

const PAGE_SIZE = 50;

export default function ProgramPage() {
  const { name } = useParams();
  const programName = decodeURIComponent(name || "");
  const [detail, setDetail] = useState<ProgramDetailResponse | null>(null);
  const [status, setStatus] = useState("");
  const [reports, setReports] = useState<ReportListItem[]>([]);
  const [totalReports, setTotalReports] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);

  // Target Hunt Dossier state (POST /api/v1/hunt)
  const [stackInput, setStackInput] = useState("");
  const [huntLoading, setHuntLoading] = useState(false);
  const [huntError, setHuntError] = useState<string | null>(null);
  const [huntDossier, setHuntDossier] = useState<HuntResponse | null>(null);
  const [copiedDossier, setCopiedDossier] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    getProgramDetail(programName, ctrl.signal)
      .then((d) => {
        if (!ctrl.signal.aborted) setDetail(d);
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, [programName]);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    setHuntDossier(null);
    setHuntError(null);
    getReports({ program: programName, status: status || undefined, offset: 0, limit: PAGE_SIZE }, ctrl.signal)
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
  }, [programName, status]);

  const handleLoadMore = async () => {
    if (loadingMore || reports.length >= totalReports) return;
    setLoadingMore(true);
    try {
      const r = await getReports({
        program: programName,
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

  const displayName = detail?.name || programName;
  const surface = detail?.surface ?? null;

  const handleGenerateHunt = async () => {
    if (huntLoading) return;
    setHuntLoading(true);
    setHuntError(null);
    try {
      const stack = stackInput
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await runHunt({ target: displayName, stack, limit: 12 });
      setHuntDossier(res);
    } catch (err) {
      setHuntError(err instanceof Error ? err.message : "Target hunt dossier failed");
    } finally {
      setHuntLoading(false);
    }
  };

  const handleCopyHunt = async () => {
    if (!huntDossier?.markdown) return;
    const ok = await copyText(huntDossier.markdown);
    if (ok) {
      setCopiedDossier(true);
      window.setTimeout(() => setCopiedDossier(false), 1600);
    }
  };

  const classNameMap = new Map(CLASSES.map((c) => [c.id, c.name]));

  return (
    <Sheet here="browse" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / <Link to="/?lens=programs">Programs</Link> / {displayName}
      </p>
      <h1>
        {detail?.logo && <img src={detail.logo} alt="" width={46} height={46} />}
        {displayName}
      </h1>

      <div className={p.facts}>
        <div>
          <b>{num(detail?.count ?? totalReports)}</b>
          <span>disclosed reports</span>
        </div>
        {detail && detail.bounty > 0 && (
          <div>
            <b data-signal="">{money(detail.bounty)}</b>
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
        <button
          type="button"
          className={p.primary}
          onClick={handleGenerateHunt}
          disabled={huntLoading}
        >
          {huntLoading ? "Compiling Target Hunt Dossier..." : "Generate Target Hunt Dossier"}
        </button>
        <Link to={`/?lens=programs&program=${encodeURIComponent(displayName)}`}>
          Inspect in Program Matrix
        </Link>
        <Link
          className={p.signal}
          to={`/analyst?program=${encodeURIComponent(displayName)}&prompt=${encodeURIComponent(`Build a hunting brief for ${displayName}: highest-paying bug classes, historical blind spots, bypass patterns, and interesting subdomains.`)}`}
        >
          Hunt {displayName} in Workbench →
        </Link>
        <Link to={`/?lens=semantic&program=${encodeURIComponent(displayName)}`}>
          Locate on Semantic Map
        </Link>
      </div>

      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 16 }}>
        <input
          value={stackInput}
          onChange={(e) => setStackInput(e.target.value)}
          placeholder="Optional tech stack tags for dossier (e.g. nginx, graphql, oauth, rails)"
          aria-label="Optional stack technologies for hunt dossier"
          style={{
            flex: "1 1 320px",
            height: 32,
            padding: "0 10px",
            background: "var(--panel)",
            border: "1px solid var(--line)",
            borderRadius: 5,
            fontSize: "0.82rem",
          }}
        />
      </div>

      {huntError && (
        <div className={p.plate} data-hot="" role="alert">
          <p>
            <b>Hunt Dossier Error:</b> {huntError}
          </p>
        </div>
      )}

      {huntLoading && (
        <div className={p.plate} role="status">
          <p>
            <b>Assembling offline Target Attack Dossier for {displayName}...</b>
          </p>
          <SkeletonLines lines={5} compact />
        </div>
      )}

      {huntDossier && !huntLoading && (
        <section
          style={{
            margin: "18px 0 28px",
            padding: "16px 20px",
            background: "var(--panel)",
            border: "1px solid var(--line-hi)",
            borderTop: "2px solid var(--signal)",
            borderRadius: 6,
          }}
        >
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              marginBottom: 12,
              paddingBottom: 10,
              borderBottom: "1px solid var(--line)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span className={p.badge} data-tone="signal">
                TARGET HUNT DOSSIER · {huntDossier.target}
              </span>
              {huntDossier.receipt && <ReceiptChip receipt={huntDossier.receipt} />}
            </div>
            <div className={p.acts} style={{ margin: 0 }}>
              <PinToEngagementBtn
                kind="hunt"
                title={`Hunt Dossier: ${huntDossier.target}`}
                contentMd={huntDossier.markdown}
                payload={huntDossier}
                defaultProgram={displayName}
              />
              <button type="button" onClick={handleCopyHunt}>
                {copiedDossier ? "Copied .md" : "Copy .md"}
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadText(`boresight-hunt-${safeSlug(displayName)}.md`, huntDossier.markdown)
                }
              >
                Download .md
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadJson(`boresight-hunt-${safeSlug(displayName)}.json`, huntDossier)
                }
              >
                Download .json
              </button>
            </div>
          </div>
          <div style={{ maxHeight: 540, overflowY: "auto", paddingRight: 6 }}>
            <Writeup linkifyCitations>{huntDossier.markdown}</Writeup>
          </div>
        </section>
      )}

      {surface && surface.branches.length > 0 && (
        <>
          <h2 data-local="">Attack Surface · {num(surface.total)} Known Subdomains</h2>
          <SurfaceDial
            program={displayName}
            logo={detail?.logo || null}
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

      {detail && detail.classes.length > 0 && (
        <>
          <h2>Disclosed Classes on {displayName}</h2>
          <Bars
            rows={detail.classes.map(([cid, count]) => ({
              name: classNameMap.get(cid.toUpperCase()) || cid,
              count,
              href: classPath(cid),
            }))}
          />
        </>
      )}

      <h2>Most Upvoted Reports</h2>
      <StatusFilter current={status} onChange={setStatus} />
      {loading ? (
        <SkeletonRows rows={6} />
      ) : reports.length === 0 ? (
        <div className={p.emptyState}>No reports match this status filter.</div>
      ) : (
        <>
          <ReportList rows={reports} showProgram={false} />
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
