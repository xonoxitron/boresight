import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Writeup from "@/components/Writeup";
import ReceiptChip from "@/components/ReceiptChip";
import { SkeletonLines } from "@/components/Skeleton";
import {
  addEngagementArtifact,
  createEngagement,
  deleteEngagement,
  deleteEngagementArtifact,
  downloadEngagementBundle,
  getEngagement,
  listEngagements,
  updateEngagement,
  verifyReceiptsChain,
} from "@/lib/api";
import { downloadJson, downloadText, safeSlug } from "@/lib/export";
import { num } from "@/lib/format";
import { useSystemHealth } from "@/lib/SystemContext";
import type {
  EngagementArtifact,
  EngagementDetail,
  EngagementSummary,
  ReceiptRecord,
  ReceiptVerifyResponse,
} from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./WorkspacePage.module.css";

const ENGAGEMENT_STATUSES = ["active", "paused", "completed", "archived"] as const;

type TrendPoint = {
  id: string;
  label: string;
  p0: number;
  p1: number;
  p2: number;
  total: number;
  isDiff: boolean;
  newCnt: number;
  escCnt: number;
  fixedCnt: number;
};

function extractScanTrend(artifacts: EngagementArtifact[]): TrendPoint[] {
  const enrichArts = [...artifacts]
    .filter((a) => a.kind === "enrich")
    .reverse(); // chronological oldest -> newest
  const points: TrendPoint[] = [];
  for (let i = 0; i < enrichArts.length; i++) {
    const a = enrichArts[i];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const pl: any = a.payload_json;
    if (!pl || typeof pl !== "object") continue;
    const c = pl.counts ?? pl.summary ?? {};
    if (typeof c.new === "number" || typeof c.new_count === "number") {
      const newCnt = Number(c.new ?? c.new_count ?? 0);
      const escCnt = Number(c.escalated ?? c.escalated_count ?? 0);
      const fixedCnt = Number(c.fixed ?? c.fixed_count ?? 0);
      points.push({
        id: String(a.id),
        label: a.created_at ? a.created_at.slice(5, 16).replace("T", " ") : `Diff #${i + 1}`,
        p0: newCnt,
        p1: escCnt,
        p2: fixedCnt,
        total: newCnt + escCnt + fixedCnt,
        isDiff: true,
        newCnt,
        escCnt,
        fixedCnt,
      });
    } else if (typeof c.p0_kev === "number" || typeof c.p1_high === "number" || Array.isArray(pl.findings)) {
      const p0 = Number(c.p0_kev ?? 0);
      const p1 = Number(c.p1_high ?? 0);
      const p2 = Number(c.p2_med ?? 0);
      const total = Number(pl.total_enriched ?? (Array.isArray(pl.findings) ? pl.findings.length : p0 + p1 + p2));
      points.push({
        id: String(a.id),
        label: a.created_at ? a.created_at.slice(5, 16).replace("T", " ") : `Scan #${i + 1}`,
        p0,
        p1,
        p2,
        total,
        isDiff: false,
        newCnt: 0,
        escCnt: 0,
        fixedCnt: 0,
      });
    }
  }
  return points;
}

/** Build deterministic engagement Markdown preserving blank lines so Setext `---` headings never occur. */
export function buildEngagementMarkdown(detail: EngagementDetail): string {
  const lines: string[] = [
    `# Engagement Workspace: ${detail.engagement.name}`,
    "",
    `- **Slug**: \`${detail.engagement.slug}\``,
  ];
  if (detail.engagement.program) lines.push(`- **Program / Target**: ${detail.engagement.program}`);
  if (detail.engagement.scope) lines.push(`- **Scope**: ${detail.engagement.scope}`);
  if (detail.engagement.status) lines.push(`- **Status**: ${detail.engagement.status}`);
  if (detail.engagement.notes) lines.push(`- **Notes**: ${detail.engagement.notes}`);
  lines.push(`- **Artifacts**: ${detail.artifacts.length}`, "");

  for (const art of detail.artifacts) {
    lines.push("---", "", `## [${art.kind.toUpperCase()}] ${art.title}`, "");
    if (art.ref_id) lines.push(`- **Ref**: \`${art.ref_id}\``);
    if (art.receipt_id) lines.push(`- **Receipt ID**: \`${art.receipt_id}\``);
    if (art.ref_id || art.receipt_id) lines.push("");
    if (art.content_md) lines.push(art.content_md.trim(), "");
    else if (art.payload_json) {
      lines.push("```json", JSON.stringify(art.payload_json, null, 2), "```", "");
    }
  }
  return lines.join("\n") + "\n";
}

function ScanTrendChart({ points }: { points: TrendPoint[] }) {
  if (points.length === 0) return null;
  const w = 640;
  const h = 156;
  const padL = 36;
  const padR = 16;
  const padT = 18;
  const padB = 28;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const maxVal = Math.max(1, ...points.flatMap((pt) => [pt.p0, pt.p1, pt.p2, pt.total]));
  const xAt = (idx: number) =>
    points.length === 1 ? padL + plotW * 0.5 : padL + (idx / (points.length - 1)) * plotW;
  const yAt = (v: number) => padT + plotH - (v / maxVal) * plotH;

  const polyline = (getter: (pt: TrendPoint) => number) =>
    points.map((pt, i) => `${xAt(i).toFixed(1)},${yAt(getter(pt)).toFixed(1)}`).join(" ");

  return (
    <section className={s.card} aria-label="Engagement Scan History Trend">
      <div className={s.trendHead}>
        <h3>Scan &amp; Remediation History ({points.length} pinned runs)</h3>
        <div className={s.trendLegend}>
          <span><i style={{ background: "var(--kev)" }} /> P0 KEV / New</span>
          <span><i style={{ background: "var(--signal)" }} /> P1 High / Escalated</span>
          <span><i style={{ background: "var(--local)" }} /> P2 Med / Fixed</span>
        </div>
      </div>
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className={s.trendSvg}
        role="img"
        aria-label={`Scan trend across ${points.length} pinned enrichment runs`}
      >
        {[0, 0.5, 1].map((frac) => {
          const y = padT + plotH * (1 - frac);
          const lbl = Math.round(maxVal * frac);
          return (
            <g key={frac}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="var(--line)" strokeDasharray="2 3" />
              <text x={padL - 6} y={y + 3} textAnchor="end" fill="var(--dim)" fontSize="9.5">
                {lbl}
              </text>
            </g>
          );
        })}
        {points.length > 1 && (
          <>
            <polyline fill="none" stroke="var(--kev)" strokeWidth="2" points={polyline((pt) => pt.p0)} />
            <polyline fill="none" stroke="var(--signal)" strokeWidth="1.8" points={polyline((pt) => pt.p1)} />
            <polyline fill="none" stroke="var(--local)" strokeWidth="1.5" strokeDasharray="4 2" points={polyline((pt) => pt.p2)} />
          </>
        )}
        {points.map((pt, i) => {
          const cx = xAt(i);
          return (
            <g key={pt.id}>
              <circle cx={cx} cy={yAt(pt.p0)} r="3.5" fill="var(--kev)">
                <title>{`${pt.label}: ${pt.isDiff ? `New ${pt.newCnt}` : `P0 KEV ${pt.p0}`}`}</title>
              </circle>
              <circle cx={cx} cy={yAt(pt.p1)} r="3" fill="var(--signal)">
                <title>{`${pt.label}: ${pt.isDiff ? `Escalated ${pt.escCnt}` : `P1 High ${pt.p1}`}`}</title>
              </circle>
              <circle cx={cx} cy={yAt(pt.p2)} r="2.8" fill="var(--local)">
                <title>{`${pt.label}: ${pt.isDiff ? `Fixed ${pt.fixedCnt}` : `P2 Med ${pt.p2}`}`}</title>
              </circle>
              <text x={cx} y={h - 8} textAnchor="middle" fill="var(--dim)" fontSize="9">
                {pt.label}
              </text>
            </g>
          );
        })}
      </svg>
    </section>
  );
}

export default function WorkspacePage() {
  const { slug: routeSlug } = useParams();
  const navigate = useNavigate();
  const { readonly } = useSystemHealth();

  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [listLoading, setListLoading] = useState(true);
  const [detail, setDetail] = useState<EngagementDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Create engagement form
  const [newName, setNewName] = useState("");
  const [newProgram, setNewProgram] = useState("");
  const [newScope, setNewScope] = useState("");
  const [newNotes, setNewNotes] = useState("");
  const [creating, setCreating] = useState(false);

  // Edit active engagement metadata form (PATCH)
  const [editingMeta, setEditingMeta] = useState(false);
  const [editName, setEditName] = useState("");
  const [editProgram, setEditProgram] = useState("");
  const [editScope, setEditScope] = useState("");
  const [editStatus, setEditStatus] = useState("active");
  const [editNotes, setEditNotes] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);

  // Quick pin artifact form
  const [artKind, setArtKind] = useState<"note" | "hunt" | "enrich" | "triage" | "report" | "cve" | "session" | "custom">("note");
  const [artTitle, setArtTitle] = useState("");
  const [artBody, setArtBody] = useState("");
  const [pinning, setPinning] = useState(false);
  const [confirmDeleteSlug, setConfirmDeleteSlug] = useState<string | null>(null);
  const [confirmDeleteArtId, setConfirmDeleteArtId] = useState<string | null>(null);
  const [collapsedArtIds, setCollapsedArtIds] = useState<Record<string, boolean>>({});
  const [bundleBusy, setBundleBusy] = useState(false);

  // Receipt verification
  const [receiptVerify, setReceiptVerify] = useState<ReceiptVerifyResponse | null>(null);

  const activeSlug = routeSlug || engagements[0]?.slug || null;

  const refreshList = useCallback(async (signal?: AbortSignal) => {
    setListLoading(true);
    try {
      const list = await listEngagements(signal);
      if (!signal?.aborted) {
        setEngagements(list);
        setError(null);
      }
    } catch (err) {
      if ((err as Error)?.name === "AbortError") return;
      if (!signal?.aborted) {
        setError(err instanceof Error ? err.message : "Could not load engagements");
      }
    } finally {
      if (!signal?.aborted) setListLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    refreshList(ctrl.signal);
    return () => ctrl.abort();
  }, [refreshList]);

  useEffect(() => {
    setEditingMeta(false);
    setConfirmDeleteArtId(null);
    if (!activeSlug) {
      setDetail(null);
      return;
    }
    const ctrl = new AbortController();
    setDetail(null);
    setDetailLoading(true);
    getEngagement(activeSlug, ctrl.signal)
      .then((d) => {
        if (!ctrl.signal.aborted) {
          setDetail(d);
          setError(null);
        }
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!ctrl.signal.aborted) {
          setDetail(null);
          setError(err instanceof Error ? err.message : `Could not load engagement ${activeSlug}`);
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setDetailLoading(false);
      });
    return () => ctrl.abort();
  }, [activeSlug]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonly || creating || !newName.trim()) return;
    setCreating(true);
    setError(null);
    setStatusMsg(null);
    try {
      const slug = safeSlug(newName.trim());
      const created = await createEngagement({
        slug,
        name: newName.trim(),
        program: newProgram.trim() || undefined,
        scope: newScope
          .split(/[,\n]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        notes: newNotes.trim() || undefined,
      });
      setNewName("");
      setNewProgram("");
      setNewScope("");
      setNewNotes("");
      setStatusMsg(`Created engagement "${created.name}" (${created.slug}).`);
      await refreshList();
      navigate(`/workspace/${encodeURIComponent(created.slug)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create engagement");
    } finally {
      setCreating(false);
    }
  };

  const openEditMeta = () => {
    if (!detail || readonly) return;
    setEditName(detail.engagement.name);
    setEditProgram(detail.engagement.program || "");
    setEditScope(detail.engagement.scope || "");
    setEditStatus(detail.engagement.status || "active");
    setEditNotes(detail.engagement.notes || "");
    setEditingMeta(true);
  };

  const handleSaveMeta = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || readonly || savingMeta || !editName.trim()) return;
    setSavingMeta(true);
    setError(null);
    try {
      await updateEngagement(detail.engagement.slug, {
        name: editName.trim(),
        program: editProgram.trim() || undefined,
        target: editProgram.trim() || undefined,
        scope: editScope
          .split(/[,\n]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        status: editStatus,
        notes: editNotes.trim(),
      });
      setEditingMeta(false);
      setStatusMsg(`Updated engagement "${editName.trim()}".`);
      const refreshed = await getEngagement(detail.engagement.slug);
      setDetail(refreshed);
      await refreshList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update engagement");
    } finally {
      setSavingMeta(false);
    }
  };

  const handlePinNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonly || pinning || !activeSlug || !artTitle.trim()) return;
    setPinning(true);
    setError(null);
    try {
      await addEngagementArtifact(activeSlug, {
        kind: artKind,
        title: artTitle.trim(),
        content_md: artBody.trim() || undefined,
      });
      setArtTitle("");
      setArtBody("");
      setStatusMsg("Artifact pinned to engagement.");
      const refreshed = await getEngagement(activeSlug);
      setDetail(refreshed);
      await refreshList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to pin artifact");
    } finally {
      setPinning(false);
    }
  };

  const handleDeleteArtifact = async (artId: number | string) => {
    if (readonly || !activeSlug) return;
    setError(null);
    try {
      await deleteEngagementArtifact(activeSlug, artId);
      setConfirmDeleteArtId(null);
      setStatusMsg("Removed artifact from engagement.");
      const refreshed = await getEngagement(activeSlug);
      setDetail(refreshed);
      await refreshList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove artifact");
    }
  };

  const handleDeleteEngagement = async (slugToDelete: string) => {
    if (readonly) return;
    setError(null);
    try {
      await deleteEngagement(slugToDelete);
      setConfirmDeleteSlug(null);
      setStatusMsg(`Deleted engagement ${slugToDelete}.`);
      if (activeSlug === slugToDelete) {
        setDetail(null);
        navigate("/workspace");
      }
      await refreshList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete engagement");
    }
  };

  const handleVerifyReceipts = async () => {
    try {
      const res = await verifyReceiptsChain();
      setReceiptVerify(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Receipt verification failed");
    }
  };

  const handleDownloadBundle = async () => {
    if (!detail || bundleBusy) return;
    setBundleBusy(true);
    setError(null);
    try {
      const { blob, filename } = await downloadEngagementBundle(detail.engagement.slug);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setStatusMsg(`Downloaded signed offline bundle (${filename}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Signed bundle export failed");
    } finally {
      setBundleBusy(false);
    }
  };

  const exportEngagementMd = () => {
    if (!detail) return;
    downloadText(`boresight-engagement-${safeSlug(detail.engagement.slug)}.md`, buildEngagementMarkdown(detail));
  };

  const scanTrendPoints = useMemo(
    () => (detail ? extractScanTrend(detail.artifacts) : []),
    [detail],
  );

  return (
    <Sheet here="workspace" className={`${p.page} ${p.xl}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Engagement Workspaces
      </p>
      <h1>Engagement Workspaces</h1>
      <p className={p.lede}>
        Organize persistent offline assessments linking target scope, Hunt Dossiers, Enrich runs,
        Pre-Report Triage drafts, private notes, and cryptographic HMAC-SHA256 receipt verification.
        Excluded automatically from public Portable Knowledge Packs.
      </p>

      {readonly && (
        <div className={p.plate} data-amber="" role="status">
          <p>
            <b>Read-Only Mode Active:</b> Existing engagements and artifacts can be inspected and
            exported, while creation, pinning, editing, and deletion are disabled.
          </p>
        </div>
      )}

      {error && (
        <div className={p.plate} data-hot="" role="alert">
          <p>
            <b>Workspace Error:</b> {error}
          </p>
        </div>
      )}

      {statusMsg && (
        <div className={p.plate} data-local="" role="status" aria-live="polite">
          <p>{statusMsg}</p>
        </div>
      )}

      <div className={s.grid}>
        {/* Left Sidebar: Engagements List + New Engagement Form */}
        <aside className={s.sidebar}>
          <section className={s.card}>
            <h2>Engagements ({num(engagements.length)})</h2>
            {listLoading ? (
              <SkeletonLines lines={3} compact />
            ) : engagements.length === 0 ? (
              <p className={s.muted}>No engagements created yet. Start one below or pin from Enrich, Triage, or Program pages.</p>
            ) : (
              <ul className={s.engList}>
                {engagements.map((eng) => (
                  <li key={eng.slug} className={s.engRow} data-active={eng.slug === activeSlug ? "" : undefined}>
                    <Link to={`/workspace/${encodeURIComponent(eng.slug)}`} className={s.engLink}>
                      <strong>{eng.name}</strong>
                      <small>
                        {eng.slug}
                        {eng.program ? ` · ${eng.program}` : ""}
                        {typeof eng.artifact_count === "number" ? ` · ${eng.artifact_count} items` : ""}
                      </small>
                    </Link>
                    {!readonly && (
                      confirmDeleteSlug === eng.slug ? (
                        <div className={s.confirmRow}>
                          <button type="button" className={s.dangerBtn} onClick={() => handleDeleteEngagement(eng.slug)}>
                            Confirm
                          </button>
                          <button type="button" className={s.ghostBtn} onClick={() => setConfirmDeleteSlug(null)}>
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className={s.ghostBtn}
                          aria-label={`Delete engagement ${eng.name}`}
                          onClick={() => setConfirmDeleteSlug(eng.slug)}
                        >
                          Delete
                        </button>
                      )
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <form className={s.card} onSubmit={handleCreate}>
            <h2>New Engagement</h2>
            <div className={s.field}>
              <label htmlFor="eng-name">Engagement Name *</label>
              <input
                id="eng-name"
                required
                disabled={readonly}
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Acme Corp Q2 Web Assessment"
              />
            </div>
            <div className={s.field}>
              <label htmlFor="eng-prog">Primary Program / Target</label>
              <input
                id="eng-prog"
                disabled={readonly}
                value={newProgram}
                onChange={(e) => setNewProgram(e.target.value)}
                placeholder="e.g. Shopify"
              />
            </div>
            <div className={s.field}>
              <label htmlFor="eng-scope">Scope Targets (comma-separated)</label>
              <input
                id="eng-scope"
                disabled={readonly}
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                placeholder="api.example.com, *.staging.example.com"
              />
            </div>
            <div className={s.field}>
              <label htmlFor="eng-notes">Operator Notes</label>
              <textarea
                id="eng-notes"
                disabled={readonly}
                value={newNotes}
                onChange={(e) => setNewNotes(e.target.value)}
                placeholder="Authorization window, focus classes, out-of-scope rules..."
              />
            </div>
            <button
              type="submit"
              className={s.primaryBtn}
              disabled={readonly || creating || !newName.trim()}
              title={readonly ? "Disabled in --readonly mode" : undefined}
            >
              {creating ? "Creating..." : "Create Engagement"}
            </button>
          </form>
        </aside>

        {/* Right Workspace Detail */}
        <section className={s.mainCol}>
          {detailLoading ? (
            <SkeletonLines lines={6} />
          ) : !detail ? (
            <div className={p.emptyState}>
              <b>Select or create an engagement workspace.</b> Every Hunt Dossier, Scanner
              Enrichment run, Pre-Report Triage draft, Report, CVE, Analyst Session, and custom
              operator note can be pinned here for unified offline handoff.
            </div>
          ) : (
            <>
              <div className={s.detailHeader}>
                <div>
                  <span className={p.badge} data-tone="signal">
                    ENGAGEMENT · {detail.engagement.slug}
                  </span>
                  <h2>{detail.engagement.name}</h2>
                  <p className={s.muted}>
                    {[detail.engagement.program, detail.engagement.scope, detail.engagement.status]
                      .filter(Boolean)
                      .join(" · ")}
                  </p>
                  {detail.engagement.notes && <p className={s.notesText}>{detail.engagement.notes}</p>}
                </div>
                <div className={s.headerActions}>
                  {!readonly && (
                    <button type="button" className={s.ghostBtn} onClick={openEditMeta}>
                      Edit Details
                    </button>
                  )}
                  <button type="button" className={s.ghostBtn} onClick={handleVerifyReceipts}>
                    Verify Receipts
                  </button>
                  <button type="button" className={s.ghostBtn} onClick={exportEngagementMd}>
                    Export .md
                  </button>
                  <button
                    type="button"
                    className={s.ghostBtn}
                    onClick={() =>
                      downloadJson(`boresight-engagement-${safeSlug(detail.engagement.slug)}.json`, detail)
                    }
                  >
                    Export .json
                  </button>
                  <button
                    type="button"
                    className={s.ghostBtn}
                    disabled={bundleBusy}
                    onClick={handleDownloadBundle}
                    title="Download tamper-evident offline evidence bundle (.zip) with HTML, Markdown, JSON, SARIF, HMAC ledger, and standalone verifier"
                  >
                    {bundleBusy ? "Bundling..." : "Download Signed Bundle (.zip)"}
                  </button>
                </div>
              </div>

              {editingMeta && !readonly && (
                <form className={s.card} onSubmit={handleSaveMeta}>
                  <h3>Edit Engagement Metadata</h3>
                  <div className={s.editGrid}>
                    <div className={s.field}>
                      <label htmlFor="edit-eng-name">Name *</label>
                      <input
                        id="edit-eng-name"
                        required
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                      />
                    </div>
                    <div className={s.field}>
                      <label htmlFor="edit-eng-status">Status</label>
                      <select
                        id="edit-eng-status"
                        value={editStatus}
                        onChange={(e) => setEditStatus(e.target.value)}
                      >
                        {ENGAGEMENT_STATUSES.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>
                  <div className={s.editGrid}>
                    <div className={s.field}>
                      <label htmlFor="edit-eng-prog">Program / Target</label>
                      <input
                        id="edit-eng-prog"
                        value={editProgram}
                        onChange={(e) => setEditProgram(e.target.value)}
                      />
                    </div>
                    <div className={s.field}>
                      <label htmlFor="edit-eng-scope">Scope Targets</label>
                      <input
                        id="edit-eng-scope"
                        value={editScope}
                        onChange={(e) => setEditScope(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className={s.field}>
                    <label htmlFor="edit-eng-notes">Notes</label>
                    <textarea
                      id="edit-eng-notes"
                      value={editNotes}
                      onChange={(e) => setEditNotes(e.target.value)}
                    />
                  </div>
                  <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
                    <button type="button" className={s.ghostBtn} onClick={() => setEditingMeta(false)}>
                      Cancel
                    </button>
                    <button type="submit" className={s.primaryBtn} disabled={savingMeta || !editName.trim()}>
                      {savingMeta ? "Saving..." : "Save Changes"}
                    </button>
                  </div>
                </form>
              )}

              {receiptVerify && (
                <div className={p.plate} data-local={receiptVerify.ok ? "" : undefined} data-hot={!receiptVerify.ok ? "" : undefined}>
                  <p>
                    <b>Receipt Chain Verification:</b>{" "}
                    {receiptVerify.ok
                      ? `PASS (${num(receiptVerify.checked)} receipts verified${receiptVerify.key_ids?.length ? ` across keys: ${receiptVerify.key_ids.join(", ")}` : ""})`
                      : `TAMPER DETECTED (${receiptVerify.broken_ids.length} broken receipts)`}
                  </p>
                </div>
              )}

              {scanTrendPoints.length > 0 && <ScanTrendChart points={scanTrendPoints} />}

              {/* Quick Pin Artifact Form */}
              <form className={s.card} onSubmit={handlePinNote}>
                <h3>Pin Artifact or Observation</h3>
                <div className={s.pinRow}>
                  <select
                    value={artKind}
                    disabled={readonly}
                    onChange={(e) => setArtKind(e.target.value as typeof artKind)}
                    aria-label="Artifact kind"
                  >
                    <option value="note">Note</option>
                    <option value="hunt">Hunt Dossier</option>
                    <option value="enrich">Enrich Run</option>
                    <option value="triage">Triage Draft</option>
                    <option value="report">Report</option>
                    <option value="cve">CVE</option>
                    <option value="session">Analyst Session</option>
                    <option value="custom">Custom</option>
                  </select>
                  <input
                    required
                    disabled={readonly}
                    value={artTitle}
                    onChange={(e) => setArtTitle(e.target.value)}
                    placeholder="Artifact title..."
                    aria-label="Artifact title"
                  />
                </div>
                <textarea
                  disabled={readonly}
                  value={artBody}
                  onChange={(e) => setArtBody(e.target.value)}
                  placeholder="Markdown notes, reproduction steps, or pasted JSON summary..."
                  aria-label="Artifact markdown body"
                  className={s.pinArea}
                />
                <button
                  type="submit"
                  className={s.primaryBtn}
                  disabled={readonly || pinning || !artTitle.trim()}
                  title={readonly ? "Disabled in --readonly mode" : undefined}
                >
                  {pinning ? "Pinning..." : "Pin Artifact to Workspace"}
                </button>
              </form>

              {/* Artifacts Timeline */}
              <div className={s.artifacts}>
                <h3>Pinned Artifacts ({num(detail.artifacts.length)})</h3>
                {detail.artifacts.length === 0 ? (
                  <div className={p.emptyState}>
                    No artifacts pinned yet. Use the Pin to Engagement button in{" "}
                    <Link to="/enrich">Enrich</Link>, <Link to="/triage">Triage</Link>,{" "}
                    <Link to="/analyst">Analyst</Link>, or any <Link to="/browse">Report / Note</Link> page.
                  </div>
                ) : (
                  detail.artifacts.map((art) => {
                    const artIdStr = String(art.id);
                    const isCollapsed = Boolean(collapsedArtIds[artIdStr]);
                    // eslint-disable-next-line @typescript-eslint/no-explicit-any
                    const embeddedReceipt = (art.payload_json as any)?.receipt as ReceiptRecord | undefined;
                    return (
                      <div key={artIdStr} className={s.artifactCard}>
                        <div className={s.artifactHead}>
                          <button
                            type="button"
                            className={s.artifactToggle}
                            aria-expanded={!isCollapsed}
                            onClick={() =>
                              setCollapsedArtIds((prev) => ({ ...prev, [artIdStr]: !prev[artIdStr] }))
                            }
                          >
                            <span className={p.badge} data-tone="local">
                              {art.kind.toUpperCase()}
                            </span>
                            <strong>{art.title}</strong>
                            {art.ref_id && <span className={p.badge}>{art.ref_id}</span>}
                          </button>
                          <div className={s.artifactMeta}>
                            {embeddedReceipt?.receipt_hmac ? (
                              <ReceiptChip receipt={embeddedReceipt} />
                            ) : art.receipt_id ? (
                              <span className={p.badge} data-tone="signal">
                                rcpt:{art.receipt_id.slice(0, 12)}
                              </span>
                            ) : null}
                            <small>{art.created_at?.replace("T", " ").slice(0, 19) || ""}</small>
                            {!readonly && (
                              <span className={s.artActions}>
                                {confirmDeleteArtId === artIdStr ? (
                                  <>
                                    <button
                                      type="button"
                                      className={s.dangerBtn}
                                      onClick={() => handleDeleteArtifact(art.id)}
                                    >
                                      Remove
                                    </button>
                                    <button
                                      type="button"
                                      className={s.ghostBtn}
                                      onClick={() => setConfirmDeleteArtId(null)}
                                    >
                                      Cancel
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    className={s.ghostBtn}
                                    title={`Unpin artifact ${art.title}`}
                                    onClick={() => setConfirmDeleteArtId(artIdStr)}
                                  >
                                    Unpin
                                  </button>
                                )}
                              </span>
                            )}
                          </div>
                        </div>
                        {!isCollapsed && (
                          <div className={s.artifactBody}>
                            {art.content_md ? (
                              <Writeup linkifyCitations>{art.content_md}</Writeup>
                            ) : art.payload_json ? (
                              <pre className={s.jsonPre}>{JSON.stringify(art.payload_json, null, 2)}</pre>
                            ) : (
                              <p className={s.muted}>No body attached.</p>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}
        </section>
      </div>
    </Sheet>
  );
}
