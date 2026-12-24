import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Writeup from "@/components/Writeup";
import { SkeletonLines } from "@/components/Skeleton";
import {
  addEngagementArtifact,
  createEngagement,
  deleteEngagement,
  getEngagement,
  listEngagements,
  verifyReceiptsChain,
} from "@/lib/api";
import { downloadJson, downloadText, safeSlug } from "@/lib/export";
import { num } from "@/lib/format";
import { useSystemHealth } from "@/lib/SystemContext";
import type { EngagementDetail, EngagementSummary, ReceiptVerifyResponse } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./WorkspacePage.module.css";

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

  // Quick pin artifact form
  const [artKind, setArtKind] = useState<"note" | "hunt" | "enrich" | "triage" | "custom">("note");
  const [artTitle, setArtTitle] = useState("");
  const [artBody, setArtBody] = useState("");
  const [pinning, setPinning] = useState(false);
  const [confirmDeleteSlug, setConfirmDeleteSlug] = useState<string | null>(null);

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
    if (!activeSlug) {
      setDetail(null);
      return;
    }
    const ctrl = new AbortController();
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

  const exportEngagementMd = () => {
    if (!detail) return;
    const lines = [
      `# Engagement Workspace: ${detail.engagement.name}`,
      "",
      `- **Slug**: \`${detail.engagement.slug}\``,
      detail.engagement.program ? `- **Program / Target**: ${detail.engagement.program}` : "",
      detail.engagement.scope ? `- **Scope**: ${detail.engagement.scope}` : "",
      detail.engagement.notes ? `- **Notes**: ${detail.engagement.notes}` : "",
      `- **Artifacts**: ${detail.artifacts.length}`,
      "",
    ].filter(Boolean);

    for (const art of detail.artifacts) {
      lines.push(`---`, "", `## [${art.kind.toUpperCase()}] ${art.title}`, "");
      if (art.content_md) lines.push(art.content_md.trim(), "");
      else if (art.payload_json) {
        lines.push("```json", JSON.stringify(art.payload_json, null, 2), "```", "");
      }
    }
    downloadText(`boresight-engagement-${safeSlug(detail.engagement.slug)}.md`, lines.join("\n") + "\n");
  };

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
            exported, while creation, pinning, and deletion are disabled.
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
              Enrichment run, Pre-Report Triage draft, and custom operator note can be pinned here
              for unified offline handoff.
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
                </div>
              </div>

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
                    <Link to="/enrich">Enrich</Link>, <Link to="/triage">Triage</Link>, or any{" "}
                    <Link to="/browse">Program</Link> page.
                  </div>
                ) : (
                  detail.artifacts.map((art) => (
                    <details key={String(art.id)} className={s.artifactCard} open>
                      <summary className={s.artifactHead}>
                        <span className={p.badge} data-tone="local">
                          {art.kind.toUpperCase()}
                        </span>
                        <strong>{art.title}</strong>
                        <small>{art.created_at?.replace("T", " ").slice(0, 19) || ""}</small>
                      </summary>
                      <div className={s.artifactBody}>
                        {art.content_md ? (
                          <Writeup linkifyCitations>{art.content_md}</Writeup>
                        ) : art.payload_json ? (
                          <pre className={s.jsonPre}>{JSON.stringify(art.payload_json, null, 2)}</pre>
                        ) : (
                          <p className={s.muted}>No body attached.</p>
                        )}
                      </div>
                    </details>
                  ))
                )}
              </div>
            </>
          )}
        </section>
      </div>
    </Sheet>
  );
}
