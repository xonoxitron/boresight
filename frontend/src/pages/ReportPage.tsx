import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { Sev } from "@/components/Bars";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import { SkeletonLines } from "@/components/Skeleton";
import Writeup from "@/components/Writeup";
import { getReportDetail, getSimilarReports } from "@/lib/api";
import { buildReportMarkdown, copyText, downloadJson, downloadText } from "@/lib/export";
import { classPath, day, money, programPath } from "@/lib/format";
import { classOf, statusLabel } from "@/lib/taxonomy";
import type { ReportDetail, SimilarResponse } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./ReportPage.module.css";

export default function ReportPage() {
  const { id } = useParams();
  const reportId = Number(id);
  const [report, setReport] = useState<ReportDetail | null>(null);
  const [similar, setSimilar] = useState<SimilarResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedReqIdx, setCopiedReqIdx] = useState<number | "all" | null>(null);
  const [exportedMd, setExportedMd] = useState(false);

  useEffect(() => {
    if (!Number.isFinite(reportId)) {
      setError("Invalid report ID");
      setLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    Promise.all([
      getReportDetail(reportId, ctrl.signal),
      getSimilarReports(reportId, 8, ctrl.signal),
    ])
      .then(([rep, sim]) => {
        if (ctrl.signal.aborted) return;
        setReport(rep);
        setSimilar(sim);
      })
      .catch((err) => {
        if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Report not found");
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [reportId]);

  if (loading) {
    return (
      <Sheet here="browse" className={s.page}>
        <div style={{ paddingTop: 48 }}>
          <SkeletonLines lines={6} />
        </div>
      </Sheet>
    );
  }

  if (error || !report) {
    return (
      <Sheet here="browse" className={s.page}>
        <div style={{ paddingTop: 48 }}>
          <div className={p.plate} data-hot="">
            <p>
              <b>Report #{id} unavailable:</b> {error || "Not found in local SQLite database."}
            </p>
          </div>
          <p className={p.acts}>
            <Link to="/browse">Back to Corpus Explorer</Link>
            <Link to="/">Back to Atlas</Link>
          </p>
        </div>
      </Sheet>
    );
  }

  const prog = report.program_name || report.program;
  const weakness = report.weakness || report.weakness_guess || null;
  const guessed = !report.weakness && Boolean(report.weakness_guess);
  const cls = classOf(weakness);
  let cves: string[] = [];
  if (Array.isArray(report.cve_ids)) {
    cves = report.cve_ids;
  } else if (typeof report.cve_ids === "string" && report.cve_ids.trim()) {
    try {
      const parsed = JSON.parse(report.cve_ids);
      if (Array.isArray(parsed)) cves = parsed.map(String);
    } catch {
      /* ignore */
    }
  }
  const h1Url = `https://hackerone.com/reports/${report.id}`;
  const bypassRefs = report.refs?.length ? report.refs : similar?.refs || [];
  const referencedBy = report.referenced_by?.length
    ? report.referenced_by
    : similar?.referenced_by || [];
  const semanticNeighbors = similar?.similar || [];
  const dupCluster = similar?.duplicates || [];
  const requestsSeen = report.requests_seen ?? [];

  const workbenchPrompt = `Analyze HackerOne report #${report.id} ("${report.title}"${prog ? ` on ${prog}` : ""}), explain the root cause and exploitation technique, check bypass patterns, and compare with similar disclosed reports.`;

  const handleExportMd = () => {
    downloadText(`boresight-report-${report.id}.md`, buildReportMarkdown(report));
    setExportedMd(true);
    window.setTimeout(() => setExportedMd(false), 1600);
  };

  const handleCopyReq = async (text: string, key: number | "all") => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedReqIdx(key);
      window.setTimeout(() => setCopiedReqIdx(null), 1500);
    }
  };

  return (
    <Sheet
      here="browse"
      className={s.page}
      actions={
        <>
          <button type="button" onClick={handleExportMd} title="Export report dossier as Markdown">
            {exportedMd ? "Saved .md" : "Export .md"}
          </button>
          <a href={h1Url} target="_blank" rel="noopener noreferrer">
            HackerOne #{report.id} ↗
          </a>
        </>
      }
    >
      <article className={s.grid}>
        <div className={s.main}>
          <p className={s.tag}>
            {report.logo && <img src={report.logo} alt="" width={22} height={22} className={s.logo} />}
            {prog ? `${prog} · ` : ""}Report #{report.id}
            {report.original_report_id ? (
              <Link
                to={`/report/${report.original_report_id}`}
                className={p.badge}
                data-tone="amber"
                style={{ textDecoration: "none" }}
              >
                Duplicate of #{report.original_report_id}
              </Link>
            ) : null}
          </p>

          <h1>{report.title}</h1>

          <div className={s.read}>
            {statusLabel(report.substate) && (
              <div>
                <b>{statusLabel(report.substate)}</b>
                <span>status</span>
              </div>
            )}
            {report.severity && report.severity !== "none" && (
              <div>
                <b>
                  <Sev level={report.severity} /> {report.severity}
                </b>
                <span>severity</span>
              </div>
            )}
            {report.cvss_score != null && (
              <div>
                <b>{report.cvss_score.toFixed(1)}</b>
                <span>CVSS</span>
              </div>
            )}
            {report.bounty ? (
              <div>
                <b style={{ color: "var(--signal)" }}>{money(report.bounty)}</b>
                <span>bounty</span>
              </div>
            ) : null}
            {report.votes ? (
              <div>
                <b>{report.votes.toLocaleString("en-US")}</b>
                <span>upvotes</span>
              </div>
            ) : null}
            {report.disclosed_at && (
              <div>
                <b>{day(report.disclosed_at)}</b>
                <span>disclosed</span>
              </div>
            )}
          </div>

          {requestsSeen.length > 0 && (
            <section className={s.reqSection}>
              <div className={s.reqHead}>
                <h2 style={{ margin: 0, flex: 1 }}>HTTP Requests Extracted ({requestsSeen.length})</h2>
                <button
                  type="button"
                  className={s.reqCopyBtn}
                  data-copied={copiedReqIdx === "all" ? "" : undefined}
                  onClick={() => handleCopyReq(requestsSeen.join("\n"), "all")}
                >
                  {copiedReqIdx === "all" ? "Copied all" : "Copy all"}
                </button>
              </div>
              <ul className={s.reqList}>
                {requestsSeen.map((reqLine, idx) => (
                  <li key={`${idx}-${reqLine.slice(0, 32)}`} className={s.reqRow}>
                    <code>{reqLine}</code>
                    <button
                      type="button"
                      className={s.reqCopyBtn}
                      data-copied={copiedReqIdx === idx ? "" : undefined}
                      onClick={() => handleCopyReq(reqLine, idx)}
                      aria-label={`Copy HTTP request ${idx + 1}`}
                    >
                      {copiedReqIdx === idx ? "Copied" : "Copy"}
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {report.summary && (
            <section className={s.summary}>
              <h2 style={{ marginTop: 0 }}>Summary</h2>
              <Writeup>{report.summary}</Writeup>
            </section>
          )}

          <section className={s.body}>
            <h2>Full Disclosure Write-up</h2>
            {report.body ? (
              <Writeup>{report.body}</Writeup>
            ) : (
              <p className={s.missing}>
                No full write-up body is stored for this disclosure yet (either still syncing in
                backfill or disclosed summary-only).{" "}
                <a href={h1Url} target="_blank" rel="noopener noreferrer">
                  View original on HackerOne ↗
                </a>
              </p>
            )}
          </section>
        </div>

        {/* Sticky Metadata, Bypass Chains & Semantic Neighbor Rail */}
        <aside className={s.side}>
          <Link
            to={`/analyst?prompt=${encodeURIComponent(workbenchPrompt)}${prog ? `&program=${encodeURIComponent(prog)}` : ""}`}
            className={s.workbenchBtn}
          >
            Analyze in Local Workbench →
          </Link>

          <div className={s.sideExportRow}>
            <PinToEngagementBtn
              compact
              kind="report"
              title={`#${report.id}: ${report.title}`}
              refId={`report:${report.id}`}
              contentMd={buildReportMarkdown(report)}
              payload={{ id: report.id, title: report.title, program: prog, severity: report.severity, bounty: report.bounty }}
              defaultProgram={prog || undefined}
            />
            <button type="button" className={s.sideExportBtn} onClick={handleExportMd}>
              {exportedMd ? "Saved .md" : "Download .md"}
            </button>
            <button
              type="button"
              className={s.sideExportBtn}
              onClick={() => downloadJson(`boresight-report-${report.id}.json`, report)}
            >
              Download .json
            </button>
            <Link
              className={s.sideExportBtn}
              to={`/?lens=semantic&report=${report.id}`}
              title="Open this report in the 2D Semantic Starburst view"
            >
              Starburst →
            </Link>
          </div>

          <dl>
            {prog && (
              <div>
                <dt>Program</dt>
                <dd>
                  <Link to={programPath(prog)}>{prog}</Link>
                </dd>
              </div>
            )}
            <div>
              <dt>Class</dt>
              <dd>
                <Link to={classPath(cls.id)}>{cls.name}</Link>
              </dd>
            </div>
            {weakness && (
              <div>
                <dt>Weakness</dt>
                <dd>
                  {weakness}
                  {guessed ? " (inferred from title)" : ""}
                </dd>
              </div>
            )}
            {report.cwe_id && (
              <div>
                <dt>CWE</dt>
                <dd>{report.cwe_id}</dd>
              </div>
            )}
            {report.h1_weakness_id != null && (
              <div>
                <dt>H1 Weakness</dt>
                <dd>#{report.h1_weakness_id}</dd>
              </div>
            )}
            {report.cvss_vector && (
              <div>
                <dt>CVSS Vector</dt>
                <dd style={{ fontSize: "0.74rem", fontVariationSettings: '"MONO" 1' }}>
                  {report.cvss_vector}
                </dd>
              </div>
            )}
            {report.original_report_id && (
              <div>
                <dt>Duplicate Of</dt>
                <dd>
                  <Link to={`/report/${report.original_report_id}`}>
                    #{report.original_report_id}
                  </Link>
                </dd>
              </div>
            )}
            {report.asset && (
              <div>
                <dt>Asset</dt>
                <dd>
                  {report.asset}
                  {report.asset_type ? ` (${report.asset_type.toLowerCase()})` : ""}
                </dd>
              </div>
            )}
            {report.reporter && (
              <div>
                <dt>Researcher</dt>
                <dd>{report.reporter}</dd>
              </div>
            )}
            {report.submitted_at && (
              <div>
                <dt>Submitted</dt>
                <dd>{day(report.submitted_at)}</dd>
              </div>
            )}
            {cves.length > 0 && (
              <div>
                <dt>CVEs</dt>
                <dd>
                  {cves.map((c, idx) => (
                    <span key={c}>
                      {idx > 0 ? ", " : ""}
                      <Link to={`/cve/${encodeURIComponent(c)}`}>{c}</Link>
                    </span>
                  ))}
                </dd>
              </div>
            )}
          </dl>

          {report.defence_tags && report.defence_tags.length > 0 && (
            <section>
              <h2>Defences Bypassed</h2>
              <div className={s.tagsRow}>
                {report.defence_tags.map((t) => (
                  <Link key={t} to={`/bypasses/${encodeURIComponent(t)}`} className={s.tagPill}>
                    {t}
                  </Link>
                ))}
              </div>
            </section>
          )}

          {(bypassRefs.length > 0 || referencedBy.length > 0) && (
            <section>
              <h2 data-local="">Bypass &amp; Fix-Regression Chains</h2>
              {bypassRefs.map((ref) => (
                <Link key={`ref-${ref.id}`} to={`/report/${ref.id}`} className={s.rel}>
                  <span>
                    References #{ref.id}
                    {ref.title ? `: ${ref.title}` : ""}
                  </span>
                  <small>earlier report / bypassed fix</small>
                </Link>
              ))}
              {referencedBy.map((ref) => (
                <Link key={`by-${ref.id}`} to={`/report/${ref.id}`} className={s.rel}>
                  <span>
                    Bypassed by #{ref.id}
                    {ref.title ? `: ${ref.title}` : ""}
                  </span>
                  <small style={{ color: "var(--signal)" }}>later regression / bypass</small>
                </Link>
              ))}
            </section>
          )}

          {dupCluster.length > 0 && (
            <section>
              <h2>Duplicate Cluster</h2>
              {dupCluster.map((d) => (
                <Link key={`dup-${d.id}`} to={`/report/${d.id}`} className={s.rel}>
                  <span>
                    #{d.id} {d.title}
                  </span>
                  <small>{[d.program, d.substate, money(d.bounty)].filter(Boolean).join(" · ")}</small>
                </Link>
              ))}
            </section>
          )}

          {semanticNeighbors.length > 0 && (
            <section>
              <h2 data-local="">Similar Reports (Int8 Vector)</h2>
              {semanticNeighbors.map((nb) => (
                <Link key={`sim-${nb.id}`} to={`/report/${nb.id}`} className={s.rel}>
                  <span>{nb.title}</span>
                  <small>
                    {[
                      typeof nb.similarity === "number"
                        ? `${(nb.similarity * 100).toFixed(1)}% cos`
                        : null,
                      nb.program,
                      nb.severity && nb.severity !== "none" ? nb.severity : null,
                      money(nb.bounty),
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </small>
                </Link>
              ))}
            </section>
          )}

          {semanticNeighbors.length === 0 && report.related && report.related.length > 0 && (
            <section>
              <h2>More in This Weakness</h2>
              {report.related.map((x) => (
                <Link key={x.id} to={`/report/${x.id}`} className={s.rel}>
                  <span>{x.title}</span>
                  <small>
                    {[x.program, x.severity && x.severity !== "none" ? x.severity : null, money(x.bounty)]
                      .filter(Boolean)
                      .join(" · ")}
                  </small>
                </Link>
              ))}
            </section>
          )}
        </aside>
      </article>

      <p className={s.foot}>
        Rendered locally with raw HTML disabled and remote images neutralized to safe outbound links.{" "}
        <a href={h1Url} target="_blank" rel="noopener noreferrer">
          Original HackerOne disclosure ↗
        </a>
      </p>
    </Sheet>
  );
}
