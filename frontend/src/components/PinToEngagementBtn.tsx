import { useState } from "react";
import { addEngagementArtifact, createEngagement, listEngagements } from "@/lib/api";
import { safeSlug } from "@/lib/export";
import { useSystemHealth } from "@/lib/SystemContext";
import type { EngagementSummary } from "@/lib/types";
import p from "@/styles/plain.module.css";

export default function PinToEngagementBtn({
  kind,
  title,
  contentMd,
  payload,
  defaultProgram,
  compact = false,
}: {
  kind: "hunt" | "enrich" | "triage" | "report" | "cve" | "note" | "custom";
  title: string;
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

  const toggleOpen = async () => {
    if (readonly) return;
    if (open) {
      setOpen(false);
      return;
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
        content_md: contentMd,
        payload,
      });
      setStatus(`Pinned to ${targetSlug}`);
      window.setTimeout(() => {
        setOpen(false);
      }, 900);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to pin artifact");
    } finally {
      setLoading(false);
    }
  };

  return (
    <span style={{ position: "relative", display: "inline-flex", alignItems: "center" }}>
      <button
        type="button"
        disabled={readonly}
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
        }}
      >
        {status ? status : "Pin to Engagement"}
      </button>

      {open && (
        <div
          role="dialog"
          aria-label="Pin to Engagement"
          style={{
            position: "absolute",
            top: "calc(100% + 6px)",
            right: 0,
            zIndex: 35,
            width: 290,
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
