import { useEffect, useRef, useState } from "react";
import { addEngagementArtifact, createEngagement, listEngagements } from "@/lib/api";
import { safeSlug } from "@/lib/export";
import { useSystemHealth } from "@/lib/SystemContext";
import { useFocusTrap } from "@/lib/useFocusTrap";
import type { EngagementSummary } from "@/lib/types";
import p from "@/styles/plain.module.css";

export type PinArtifactKind =
  | "hunt"
  | "enrich"
  | "triage"
  | "report"
  | "cve"
  | "note"
  | "session"
  | "custom";

export default function PinToEngagementBtn({
  kind,
  title,
  refId,
  receiptId,
  contentMd,
  payload,
  defaultProgram,
  compact = false,
}: {
  kind: PinArtifactKind;
  title: string;
  refId?: string;
  receiptId?: string;
  contentMd?: string;
  payload?: unknown;
  defaultProgram?: string;
  compact?: boolean;
}) {
  const { readonly } = useSystemHealth();
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [engagements, setEngagements] = useState<EngagementSummary[]>([]);
  const [selectedSlug, setSelectedSlug] = useState("");
  const [newName, setNewName] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [alignLeft, setAlignLeft] = useState(false);
  const [flipUp, setFlipUp] = useState(false);

  const wrapRef = useRef<HTMLSpanElement>(null);
  const popRef = useRef<HTMLDivElement>(null);
  const closeTimerRef = useRef<number | null>(null);
  const restoreFocusRef = useRef(true);

  useFocusTrap(popRef, open, () => {
    restoreFocusRef.current = true;
    setOpen(false);
  }, restoreFocusRef);

  // Reset transient pin feedback when the bound target item changes
  useEffect(() => {
    setStatus(null);
    setError(null);
  }, [kind, title, refId, receiptId]);

  // Clean up pending close timer on unmount
  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
    };
  }, []);

  // Close on outside click without stealing focus from the clicked external target
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (wrapRef.current && target && !wrapRef.current.contains(target)) {
        restoreFocusRef.current = false;
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    return () => document.removeEventListener("mousedown", onDown);
  }, [open]);

  const toggleOpen = async () => {
    if (readonly) return;
    if (open) {
      restoreFocusRef.current = true;
      setOpen(false);
      return;
    }
    restoreFocusRef.current = true;
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    if (wrapRef.current) {
      const rect = wrapRef.current.getBoundingClientRect();
      setAlignLeft(rect.right < 306);
      setFlipUp(window.innerHeight - rect.bottom < 230 && rect.top > 240);
    }
    setOpen(true);
    setError(null);
    setStatus(null);
    setLoading(true);
    try {
      const list = await listEngagements();
      setEngagements(list);
      if (list.length > 0) setSelectedSlug(list[0].slug);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load engagements");
    } finally {
      setLoading(false);
    }
  };

  const handlePin = async () => {
    if (readonly || loading) return;
    setLoading(true);
    setError(null);
    try {
      let targetSlug = selectedSlug;
      if (!targetSlug && newName.trim()) {
        const slug = safeSlug(newName.trim());
        const created = await createEngagement({
          slug,
          name: newName.trim(),
          program: defaultProgram || undefined,
        });
        targetSlug = created.slug;
      }
      if (!targetSlug) {
        setError("Select an engagement or enter a new engagement name.");
        setLoading(false);
        return;
      }
      await addEngagementArtifact(targetSlug, {
        kind,
        title: title.slice(0, 200),
        ref_id: refId || undefined,
        receipt_id: receiptId || undefined,
        content_md: contentMd,
        payload,
      });
      setStatus(`Pinned to ${targetSlug}`);
      restoreFocusRef.current = true;
      setOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to pin artifact");
    } finally {
      setLoading(false);
    }
  };

  return (
    <span ref={wrapRef} style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
      <button
        type="button"
        disabled={readonly}
        aria-expanded={open}
        aria-haspopup="dialog"
        title={
          readonly
            ? "Disabled in --readonly mode"
            : "Pin this artifact to a persistent local Engagement Workspace"
        }
        onClick={toggleOpen}
        style={{
          height: compact ? 28 : 32,
          padding: compact ? "0 10px" : "0 12px",
          borderRadius: 5,
          background: "var(--raise)",
          border: "1px solid var(--line)",
          color: readonly ? "var(--dim)" : "var(--ink)",
          fontSize: compact ? "0.71rem" : "0.78rem",
          fontVariationSettings: '"MONO" 0.55',
          opacity: readonly ? 0.55 : 1,
          cursor: readonly ? "not-allowed" : "pointer",
          whiteSpace: "nowrap",
        }}
      >
        {status ? status : "Pin to Engagement"}
      </button>

      {open && (
        <div
          ref={popRef}
          role="dialog"
          aria-modal="true"
          aria-label="Pin to Engagement"
          tabIndex={-1}
          style={{
            position: "absolute",
            ...(flipUp ? { bottom: "calc(100% + 6px)" } : { top: "calc(100% + 6px)" }),
            ...(alignLeft ? { left: 0 } : { right: 0 }),
            zIndex: 35,
            width: "min(290px, calc(100vw - 24px))",
            padding: 12,
            background: "var(--panel)",
            border: "1px solid var(--line-hi)",
            borderRadius: 6,
            boxShadow: "0 14px 36px rgba(var(--shadow-rgb), 0.4)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <strong style={{ fontSize: "0.74rem", fontVariationSettings: '"MONO" 0.6', color: "var(--signal)" }}>
            PIN TO LOCAL ENGAGEMENT
          </strong>
          {engagements.length > 0 && (
            <select
              data-autofocus=""
              value={selectedSlug}
              onChange={(e) => setSelectedSlug(e.target.value)}
              aria-label="Target engagement"
              style={{
                width: "100%",
                padding: "6px 8px",
                background: "var(--bg)",
                border: "1px solid var(--line)",
                borderRadius: 4,
                fontSize: "0.78rem",
              }}
            >
              {engagements.map((e) => (
                <option key={e.slug} value={e.slug}>
                  {e.name} ({e.slug})
                </option>
              ))}
              <option value="">+ Create new engagement...</option>
            </select>
          )}
          {(!selectedSlug || engagements.length === 0) && (
            <input
              data-autofocus={engagements.length === 0 ? "" : undefined}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="New engagement name (e.g. Acme Q1)"
              aria-label="New engagement name"
              style={{
                width: "100%",
                padding: "6px 8px",
                background: "var(--bg)",
                border: "1px solid var(--line)",
                borderRadius: 4,
                fontSize: "0.78rem",
              }}
            />
          )}
          {error && (
            <span className={p.badge} data-tone="kev" role="alert" style={{ whiteSpace: "normal" }}>
              {error}
            </span>
          )}
          {status && (
            <span className={p.badge} data-tone="local" role="status">
              {status}
            </span>
          )}
          <div style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
            <button
              type="button"
              onClick={() => setOpen(false)}
              style={{
                padding: "4px 10px",
                borderRadius: 4,
                background: "var(--raise)",
                border: "1px solid var(--line)",
                fontSize: "0.72rem",
              }}
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={handlePin}
              style={{
                padding: "4px 12px",
                borderRadius: 4,
                background: "var(--signal)",
                color: "var(--signal-ink)",
                fontSize: "0.72rem",
                fontWeight: 600,
              }}
            >
              {loading ? "Saving..." : "Save Pin"}
            </button>
          </div>
        </div>
      )}
    </span>
  );
}
