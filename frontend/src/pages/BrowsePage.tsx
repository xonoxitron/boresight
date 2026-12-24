import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import ReportList, { StatusFilter } from "@/components/ReportList";
import { Sev } from "@/components/Bars";
import Writeup from "@/components/Writeup";
import ReceiptChip from "@/components/ReceiptChip";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import { SkeletonLines, SkeletonRows } from "@/components/Skeleton";
import {
  createCustomDoc,
  deleteCustomDoc,
  getCustomDocs,
  getReports,
  semanticSearch,
} from "@/lib/api";
import {
  buildNotesBundleMarkdown,
  buildNotesCsv,
  buildReportsCsv,
  buildSemanticHitsCsv,
  downloadText,
} from "@/lib/export";
import { money, num, shortHash } from "@/lib/format";
import { useSystemHealth } from "@/lib/SystemContext";
import { CLASSES, SEVERITIES } from "@/lib/taxonomy";
import type { CustomDoc, ReceiptRecord, ReportListItem, SemanticHit } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./BrowsePage.module.css";

type SearchMode = "hybrid" | "semantic" | "lexical";

const PAGE_SIZE = 50;

export default function BrowsePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { health, readonly } = useSystemHealth();
  const initialTab = searchParams.get("tab") === "notes" ? "notes" : "reports";
  const [tab, setTab] = useState<"reports" | "notes">(initialTab);

  // Reports explorer state
  const [query, setQuery] = useState(searchParams.get("q") || "");
  const [debouncedQ, setDebouncedQ] = useState(query);
  const [mode, setMode] = useState<SearchMode>("hybrid");
  const [scope, setScope] = useState<"reports" | "all" | "techniques">("reports");
  const [alpha, setAlpha] = useState(0.5);
  const [cls, setCls] = useState(searchParams.get("class") || "");
  const [minSev, setMinSev] = useState("");
  const [minBounty, setMinBounty] = useState("");
  const [program, setProgram] = useState("");
  const [status, setStatus] = useState("");
  const [sort, setSort] = useState("votes");

  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [reportsError, setReportsError] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [rows, setRows] = useState<ReportListItem[]>([]);
  const [semHits, setSemHits] = useState<SemanticHit[] | null>(null);
  const [receipt, setReceipt] = useState<ReceiptRecord | null>(null);
  const [effectiveMode, setEffectiveMode] = useState<string>("");

  // Custom notes state
  const [notes, setNotes] = useState<CustomDoc[]>([]);
  const [notesCount, setNotesCount] = useState<number>(health?.database?.custom_docs_count ?? 0);
  const [noteSearch, setNoteSearch] = useState("");
  const [notesLoading, setNotesLoading] = useState(false);
  const [notesError, setNotesError] = useState<string | null>(null);
  const [activeNote, setActiveNote] = useState<CustomDoc | null>(null);
  const [editingSlug, setEditingSlug] = useState<string | null>(null);
  const [confirmDeleteSlug, setConfirmDeleteSlug] = useState<string | null>(null);
  const [splitPreview, setSplitPreview] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const [noteTitle, setNoteTitle] = useState("");
  const [noteSlug, setNoteSlug] = useState("");
  const [noteProgram, setNoteProgram] = useState("");
  const [noteClass, setNoteClass] = useState("");
  const [noteSev, setNoteSev] = useState("medium");
  const [noteTags, setNoteTags] = useState("");
  const [noteContent, setNoteContent] = useState("");
  const [noteMsg, setNoteMsg] = useState<string | null>(null);
  const [noteSaving, setNoteSaving] = useState(false);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(query.trim()), 220);
    return () => clearTimeout(t);
  }, [query]);

  // Sync ?tab= and ?note=<slug> deep-links from FindModal / external links
  const requestedNoteSlug = searchParams.get("note");
  useEffect(() => {
    const paramTab = searchParams.get("tab") === "notes" ? "notes" : null;
    if (paramTab === "notes" && tab !== "notes") {
      setTab("notes");
    }
  }, [searchParams, tab]);

  useEffect(() => {
    if (!requestedNoteSlug || notes.length === 0) return;
    const target = notes.find(
      (n) =>
        n.slug.toLowerCase() === requestedNoteSlug.toLowerCase() ||
        String(n.id) === requestedNoteSlug,
    );
    if (target) {
      setActiveNote(target);
    }
  }, [requestedNoteSlug, notes]);

  // Fetch initial custom notes count on mount so tab badge is immediately accurate
  useEffect(() => {
    const ctrl = new AbortController();
    getCustomDocs("", ctrl.signal)
      .then((list) => {
        if (!ctrl.signal.aborted) {
          setNotesCount(list.length);
          if (tab === "notes") setNotes(list);
        }
      })
      .catch(() => {});
    return () => ctrl.abort();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Fetch reports or semantic hits with AbortController
  useEffect(() => {
    if (tab !== "reports") return;
    const ctrl = new AbortController();
    setLoading(true);
    setReportsError(null);
    const minBountyNum = Number(minBounty) || 0;
    const useVector = debouncedQ.length >= 2 && (mode === "hybrid" || mode === "semantic");

    if (useVector) {
      semanticSearch(
        {
          query: debouncedQ,
          scope,
          mode,
          alpha,
          topic: cls || undefined,
          program: program.trim() || undefined,
          min_severity: minSev || undefined,
          status: status || undefined,
          limit: 40,
        },
        ctrl.signal,
      )
        .then((res) => {
          if (ctrl.signal.aborted) return;
          const filtered =
            minBountyNum > 0
              ? res.results.filter((h) => (h.bounty ?? 0) >= minBountyNum)
              : res.results;
          setSemHits(filtered);
          setTotal(minBountyNum > 0 ? filtered.length : res.total);
          setReceipt(res.receipt ?? null);
          setEffectiveMode(res.effective_mode || mode);
          setRows([]);
        })
        .catch((err) => {
          if (ctrl.signal.aborted || (err as Error)?.name === "AbortError") return;
          getReports(
            {
              q: debouncedQ,
              cls: cls || undefined,
              program: program.trim() || undefined,
              min_severity: minSev || undefined,
              min_bounty: minBountyNum || undefined,
              status: status || undefined,
              sort,
              limit: PAGE_SIZE,
            },
            ctrl.signal,
          )
            .then((lex) => {
              if (ctrl.signal.aborted) return;
              setSemHits(null);
              setRows(lex.rows);
              setTotal(lex.total);
              setEffectiveMode("lexical-fallback");
            })
            .catch((lexErr) => {
              if ((lexErr as Error)?.name === "AbortError") return;
              if (!ctrl.signal.aborted) {
                setReportsError(lexErr instanceof Error ? lexErr.message : "Failed to search reports");
              }
            });
        })
        .finally(() => {
          if (!ctrl.signal.aborted) setLoading(false);
        });
    } else {
      getReports(
        {
          q: debouncedQ || undefined,
          cls: cls || undefined,
          program: program.trim() || undefined,
          min_severity: minSev || undefined,
          min_bounty: minBountyNum || undefined,
          status: status || undefined,
          sort,
          offset: 0,
          limit: PAGE_SIZE,
        },
        ctrl.signal,
      )
        .then((res) => {
          if (ctrl.signal.aborted) return;
          setSemHits(null);
          setReceipt(null);
          setEffectiveMode("lexical");
          setRows(res.rows);
          setTotal(res.total);
        })
        .catch((err) => {
          if ((err as Error)?.name === "AbortError") return;
          if (!ctrl.signal.aborted) {
            setRows([]);
            setTotal(0);
            setReportsError(err instanceof Error ? err.message : "Failed to load reports");
          }
        })
        .finally(() => {
          if (!ctrl.signal.aborted) setLoading(false);
        });
    }
    return () => ctrl.abort();
  }, [tab, debouncedQ, mode, scope, alpha, cls, program, minSev, minBounty, status, sort]);

  const handleLoadMoreReports = async () => {
    if (loadingMore || semHits || rows.length >= total) return;
    setLoadingMore(true);
    try {
      const res = await getReports({
        q: debouncedQ || undefined,
        cls: cls || undefined,
        program: program.trim() || undefined,
        min_severity: minSev || undefined,
        min_bounty: Number(minBounty) || undefined,
        status: status || undefined,
        sort,
        offset: rows.length,
        limit: PAGE_SIZE,
      });
      setRows((prev) => {
        const seen = new Set(prev.map((r) => r.id));
        const extra = res.rows.filter((r) => !seen.has(r.id));
        return [...prev, ...extra];
      });
      setTotal(res.total);
    } catch (err) {
      setReportsError(err instanceof Error ? err.message : "Failed to load more reports");
    } finally {
      setLoadingMore(false);
    }
  };

  const loadNotes = useCallback((q = "", signal?: AbortSignal) => {
    setNotesLoading(true);
    setNotesError(null);
    getCustomDocs(q, signal)
      .then((list) => {
        if (!signal?.aborted) {
          setNotes(list);
          if (!q) setNotesCount(list.length);
        }
      })
      .catch((err) => {
        if ((err as Error)?.name === "AbortError") return;
        if (!signal?.aborted) {
          setNotesError(err instanceof Error ? err.message : "Failed to load custom notes");
        }
      })
      .finally(() => {
        if (!signal?.aborted) setNotesLoading(false);
      });
  }, []);

  useEffect(() => {
    if (tab !== "notes") return;
    const ctrl = new AbortController();
    const t = setTimeout(() => loadNotes(noteSearch.trim(), ctrl.signal), 180);
    return () => {
      clearTimeout(t);
      ctrl.abort();
    };
  }, [tab, noteSearch, loadNotes]);

  const resetNoteForm = () => {
    setEditingSlug(null);
    setNoteTitle("");
    setNoteSlug("");
    setNoteProgram("");
    setNoteClass("");
    setNoteSev("medium");
    setNoteTags("");
    setNoteContent("");
  };

  const handleStartEdit = (doc: CustomDoc) => {
    if (readonly) return;
    setEditingSlug(doc.slug);
    setNoteSlug(doc.slug);
    setNoteTitle(doc.title);
    setNoteProgram(doc.program || "");
    setNoteClass(doc.vuln_class || "");
    setNoteSev(doc.severity || "medium");
    setNoteTags(doc.tags.join(", "));
    setNoteContent(doc.content);
    setNoteMsg(null);
    setNotesError(null);
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (readonly || !noteTitle.trim() || !noteContent.trim() || noteSaving) return;
    setNoteSaving(true);
    setNoteMsg(null);
    setNotesError(null);
    const slug =
      editingSlug ||
      noteSlug.trim() ||
      noteTitle
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "")
        .slice(0, 64) +
        "-" +
        Date.now().toString(36).slice(-4);
    try {
      await createCustomDoc({
        slug,
        title: noteTitle.trim(),
        program: noteProgram.trim() || undefined,
        vuln_class: noteClass || undefined,
        severity: noteSev || undefined,
        tags: noteTags
          .split(",")
          .map((t) => t.trim())
          .filter(Boolean),
        content: noteContent,
      });
      const wasEdit = Boolean(editingSlug);
      resetNoteForm();
      setNoteMsg(
        wasEdit
          ? `Updated note "${slug}", re-indexed FTS5, and refreshed local Int8 vector.`
          : "Saved, FTS5-indexed, and embedded into local SQLite.",
      );
      loadNotes(noteSearch.trim());
    } catch (err) {
      setNotesError(err instanceof Error ? err.message : "Failed to save note");
    } finally {
      setNoteSaving(false);
    }
  };

  const handleBulkMarkdownImport = async (files: FileList | File[]) => {
    if (readonly) return;
    const list = Array.from(files).filter((f) => /\.(md|markdown|txt)$/i.test(f.name));
    if (list.length === 0) return;

    if (list.length === 1) {
      const file = list[0];
      const txt = await file.text();
      setNoteContent(txt);
      if (!noteTitle) setNoteTitle(file.name.replace(/\.(md|markdown|txt)$/i, ""));
      return;
    }

    // Multi-file batch upsert with explicit slug collision disambiguation (never silently overwrite!)
    setNoteSaving(true);
    setNotesError(null);
    let imported = 0;
    const renamed: string[] = [];
    const usedSlugs = new Set(notes.map((n) => n.slug.toLowerCase()));
    try {
      for (const file of list) {
        const txt = await file.text();
        if (!txt.trim()) continue;
        const baseName = file.name.replace(/\.(md|markdown|txt)$/i, "");
        const baseSlug =
          baseName
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "-")
            .replace(/^-|-$/g, "")
            .slice(0, 56) || `note-${Date.now().toString(36)}`;
        let slug = baseSlug;
        if (usedSlugs.has(slug.toLowerCase())) {
          let suffix = 2;
          while (usedSlugs.has(`${baseSlug}-${suffix}`.toLowerCase())) suffix++;
          slug = `${baseSlug}-${suffix}`;
          renamed.push(`${baseSlug} -> ${slug}`);
        }
        usedSlugs.add(slug.toLowerCase());
        await createCustomDoc({
          slug,
          title: baseName,
          program: noteProgram.trim() || undefined,
          vuln_class: noteClass || undefined,
          severity: noteSev || undefined,
          tags: ["imported"],
          content: txt,
        });
        imported++;
      }
      setNoteMsg(
        `Imported ${imported} Markdown files into local custom_docs + FTS5 + Int8 vectors.${
          renamed.length > 0 ? ` Disambiguated colliding slugs: ${renamed.join(", ")}.` : ""
        }`,
      );
      loadNotes(noteSearch.trim());
    } catch (err) {
      setNotesError(err instanceof Error ? err.message : "Bulk import failed");
    } finally {
      setNoteSaving(false);
    }
  };

  const handleConfirmDelete = async (slug: string) => {
    if (readonly) return;
    setNotesError(null);
    try {
      await deleteCustomDoc(slug);
      setConfirmDeleteSlug(null);
      if (activeNote?.slug === slug) setActiveNote(null);
      if (editingSlug === slug) resetNoteForm();
      setNoteMsg(`Deleted note "${slug}".`);
      loadNotes(noteSearch.trim());
    } catch (err) {
      setNotesError(err instanceof Error ? err.message : "Failed to delete note");
    }
  };

  // Preserve URL search params across tab switches
  const switchTab = (next: "reports" | "notes") => {
    setTab(next);
    const sp = new URLSearchParams(searchParams);
    if (next === "notes") sp.set("tab", "notes");
    else sp.delete("tab");
    setSearchParams(sp);
  };

  return (
    <Sheet here="browse" className={`${p.page} ${p.xl}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Corpus Explorer &amp; Custom Notes
      </p>
      <h1>Corpus Explorer</h1>

      <div className={s.tabs} role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "reports"}
          onClick={() => switchTab("reports")}
        >
          Disclosed Reports
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "notes"}
          onClick={() => switchTab("notes")}
        >
          Custom Notes ({notesCount})
        </button>
      </div>

      {tab === "reports" ? (
        <>
          <div className={s.searchBar}>
            <input
              className={s.searchInput}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search write-ups & titles (e.g. 'bypass SSRF allowlist via redirect', 'GraphQL IDOR')..."
              aria-label="Search reports"
            />
            <div className={p.pick} style={{ margin: 0 }} role="group" aria-label="Search mode">
              {(["hybrid", "semantic", "lexical"] as SearchMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  aria-pressed={mode === m}
                  onClick={() => setMode(m)}
                >
                  {m[0].toUpperCase() + m.slice(1)}
                </button>
              ))}
            </div>
            {mode === "hybrid" && (
              <label className={s.alphaWrap}>
                <span>Vector α={alpha.toFixed(2)}</span>
                <input
                  type="range"
                  min="0.1"
                  max="0.9"
                  step="0.05"
                  value={alpha}
                  onChange={(e) => setAlpha(Number(e.target.value))}
                />
              </label>
            )}
          </div>

          <div className={s.filters}>
            <select
              value={scope}
              onChange={(e) => setScope(e.target.value as "reports" | "all" | "techniques")}
              aria-label="Search scope"
            >
              <option value="reports">Scope: Reports</option>
              <option value="all">Scope: All Corpus</option>
              <option value="techniques">Scope: Knowledge &amp; Payloads</option>
            </select>
            <select value={cls} onChange={(e) => setCls(e.target.value)} aria-label="Class">
              <option value="">All Classes</option>
              {CLASSES.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} · {c.name}
                </option>
              ))}
            </select>
            <select
              value={minSev}
              onChange={(e) => setMinSev(e.target.value)}
              aria-label="Minimum severity"
            >
              <option value="">Any Severity</option>
              {SEVERITIES.filter((x) => x !== "none").map((sv) => (
                <option key={sv} value={sv}>
                  &gt;= {sv}
                </option>
              ))}
            </select>
            <input
              value={program}
              onChange={(e) => setProgram(e.target.value)}
              placeholder="Program filter..."
              aria-label="Filter by program"
              style={{ width: 160 }}
            />
            <input
              type="number"
              min="0"
              step="500"
              value={minBounty}
              onChange={(e) => setMinBounty(e.target.value)}
              placeholder="Min bounty $"
              aria-label="Minimum bounty"
              style={{ width: 130 }}
            />
            {!semHits && (
              <select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort">
                <option value="votes">Most upvoted</option>
                <option value="bounty">Biggest bounty</option>
                <option value="new">Newest disclosed</option>
              </select>
            )}
          </div>

          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              marginBottom: 12,
            }}
          >
            <StatusFilter current={status} onChange={setStatus} />
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span className={p.badge} role="status" aria-live="polite">
                {loading ? "Querying..." : `${num(total)} matches · ${effectiveMode || mode}`}
              </span>
              {((semHits && semHits.length > 0) || (!semHits && rows.length > 0)) && (
                <button
                  type="button"
                  className={s.miniExportBtn}
                  onClick={() =>
                    downloadText(
                      semHits ? "boresight-semantic-hits.csv" : "boresight-reports.csv",
                      semHits ? buildSemanticHitsCsv(semHits) : buildReportsCsv(rows),
                      "text/csv;charset=utf-8",
                    )
                  }
                >
                  Export .csv
                </button>
              )}
              {receipt && <ReceiptChip receipt={receipt} />}
            </div>
          </div>

          {reportsError && (
            <div className={p.plate} data-hot="" role="alert">
              <p>
                <b>Search Error:</b> {reportsError}
              </p>
            </div>
          )}

          {loading && !semHits && rows.length === 0 ? (
            <SkeletonRows rows={8} />
          ) : semHits ? (
            semHits.length === 0 ? (
              <div className={p.emptyState}>
                <b>No vector/hybrid matches found.</b> Try switching to Lexical mode or broadening
                filters.
              </div>
            ) : (
              <ol className={p.reports}>
                {semHits.map((h, i) => {
                  const href =
                    h.kind === "technique" && h.topic
                      ? `/payloads/${encodeURIComponent(h.topic)}${h.source ? `?source=${encodeURIComponent(h.source)}` : ""}`
                      : h.kind === "cve"
                        ? `/cve/${encodeURIComponent(String(h.id))}`
                        : h.kind === "custom_doc"
                          ? `/browse?tab=notes&note=${encodeURIComponent(h.slug || String(h.id))}`
                          : `/report/${h.report_id ?? h.id}`;
                  return (
                    <li key={`${h.kind}-${h.id}-${i}`}>
                      <Sev level={h.severity} />
                      <div>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          {h.kind === "technique" && (
                            <span className={p.badge} data-tone="local">
                              {h.source || "Payload"}
                            </span>
                          )}
                          {h.kind === "cve" && (
                            <span className={p.badge} data-tone="kev">
                              CVE
                            </span>
                          )}
                          {h.kind === "custom_doc" && (
                            <span className={p.badge} data-tone="local">
                              Note
                            </span>
                          )}
                          <Link to={href}>{h.title}</Link>
                        </div>
                        {h.snippet && (
                          <small style={{ color: "var(--ink)", opacity: 0.78 }}>{h.snippet}</small>
                        )}
                        <small>
                          {[
                            h.kind === "report" || h.kind === "section"
                              ? `#${h.report_id ?? h.id}`
                              : h.kind === "technique"
                                ? h.topic
                                : String(h.id),
                            h.source && h.kind !== "technique" ? h.source : null,
                            h.program,
                            h.weakness,
                            h.severity,
                            typeof h.semantic_score === "number"
                              ? `cos ${h.semantic_score.toFixed(3)}`
                              : null,
                            typeof h.rrf_score === "number"
                              ? `rrf ${h.rrf_score.toFixed(4)}`
                              : null,
                          ]
                            .filter(Boolean)
                            .join(" · ")}
                        </small>
                      </div>
                      <span className={p.num}>{money(h.bounty)}</span>
                      <span className={p.num} data-local="">
                        {typeof h.semantic_score === "number"
                          ? `${(h.semantic_score * 100).toFixed(0)}%`
                          : h.score.toFixed(3)}
                      </span>
                    </li>
                  );
                })}
              </ol>
            )
          ) : rows.length === 0 && !loading ? (
            <div className={p.emptyState}>
              <b>No reports match the current filter set.</b>
            </div>
          ) : (
            <>
              <ReportList rows={rows} />
              {rows.length < total && (
                <div style={{ marginTop: 18 }}>
                  <button
                    type="button"
                    className={s.loadMoreBtn}
                    disabled={loadingMore}
                    onClick={handleLoadMoreReports}
                  >
                    {loadingMore
                      ? "Loading more..."
                      : `Load more (${num(rows.length)} of ${num(total)} shown)`}
                  </button>
                </div>
              )}
            </>
          )}
        </>
      ) : (
        <div className={s.notesGrid}>
          {/* Composer for local private Markdown notes */}
          <form
            className={s.noteForm}
            data-drag={dragActive ? "" : undefined}
            onSubmit={handleSaveNote}
            onDragOver={(e) => {
              if (readonly) return;
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              if (!readonly && e.dataTransfer.files?.length) {
                handleBulkMarkdownImport(e.dataTransfer.files);
              }
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <h2 style={{ margin: "0 0 4px" }} data-local="">
                {editingSlug ? `Edit Note (${editingSlug})` : "Index Private Research Note"}
              </h2>
              {editingSlug && (
                <button type="button" className={s.miniExportBtn} onClick={resetNoteForm}>
                  Cancel Edit
                </button>
              )}
            </div>

            {readonly && (
              <div className={p.plate} data-amber="" style={{ margin: 0 }}>
                <p>
                  <b>Read-Only Mode:</b> Creating, editing, importing, and deleting private notes
                  is disabled while running with <code>--readonly</code>.
                </p>
              </div>
            )}

            <p style={{ fontSize: "0.84rem", color: "var(--dim)", margin: 0 }}>
              Stored locally in <code>custom_docs</code> + FTS5 + Int8 vector table. Drop one or
              multiple <code>.md</code> files directly onto this form to import.
            </p>
            <div>
              <label htmlFor="n-title">Title *</label>
              <input
                id="n-title"
                required
                disabled={readonly}
                value={noteTitle}
                onChange={(e) => setNoteTitle(e.target.value)}
                placeholder="e.g. Internal OAuth state fixation bypass note"
              />
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div>
                <label htmlFor="n-slug">Slug {editingSlug ? "(locked for update)" : "(optional)"}</label>
                <input
                  id="n-slug"
                  disabled={readonly || Boolean(editingSlug)}
                  value={noteSlug}
                  onChange={(e) => setNoteSlug(e.target.value)}
                  placeholder="auto-generated if empty"
                />
              </div>
              <div>
                <label htmlFor="n-prog">Program / Engagement</label>
                <input
                  id="n-prog"
                  disabled={readonly}
                  value={noteProgram}
                  onChange={(e) => setNoteProgram(e.target.value)}
                  placeholder="e.g. acme-q1"
                />
              </div>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div>
                <label htmlFor="n-cls">Class</label>
                <select
                  id="n-cls"
                  disabled={readonly}
                  value={noteClass}
                  onChange={(e) => setNoteClass(e.target.value)}
                >
                  <option value="">Unspecified</option>
                  {CLASSES.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id} · {c.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="n-sev">Severity</label>
                <select id="n-sev" disabled={readonly} value={noteSev} onChange={(e) => setNoteSev(e.target.value)}>
                  {SEVERITIES.map((sv) => (
                    <option key={sv} value={sv}>
                      {sv}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label htmlFor="n-tags">Tags (comma-separated)</label>
              <input
                id="n-tags"
                disabled={readonly}
                value={noteTags}
                onChange={(e) => setNoteTags(e.target.value)}
                placeholder="oauth, waf, bypass, internal"
              />
            </div>
            <div>
              <label htmlFor="n-file">Import Markdown File(s) (.md / .txt)</label>
              <input
                id="n-file"
                type="file"
                multiple
                disabled={readonly}
                accept=".md,.markdown,.txt,text/markdown,text/plain"
                onChange={(e) => {
                  if (e.target.files?.length) handleBulkMarkdownImport(e.target.files);
                }}
              />
            </div>
            <div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                <label htmlFor="n-body" style={{ margin: 0 }}>
                  Markdown Content *
                </label>
                <button
                  type="button"
                  className={s.miniExportBtn}
                  aria-pressed={splitPreview}
                  onClick={() => setSplitPreview((v) => !v)}
                >
                  {splitPreview ? "Hide Preview" : "Split Preview"}
                </button>
              </div>
              <div className={splitPreview ? s.splitWrap : undefined}>
                <textarea
                  id="n-body"
                  required
                  disabled={readonly}
                  value={noteContent}
                  onChange={(e) => setNoteContent(e.target.value)}
                  placeholder="Write reproduction notes, HTTP requests, bypass observations..."
                />
                {splitPreview && (
                  <div className={s.livePreview}>
                    {noteContent.trim() ? (
                      <Writeup linkifyCitations>{noteContent}</Writeup>
                    ) : (
                      <span style={{ color: "var(--dim)", fontSize: "0.8rem" }}>Live Markdown preview...</span>
                    )}
                  </div>
                )}
              </div>
            </div>
            <button
              type="submit"
              disabled={readonly || noteSaving || !noteTitle.trim() || !noteContent.trim()}
              title={readonly ? "Disabled in --readonly mode" : undefined}
              style={{
                height: 38,
                borderRadius: 6,
                background: "var(--local)",
                color: "var(--local-ink)",
                fontWeight: 600,
                fontSize: "0.84rem",
                fontVariationSettings: '"MONO" 0.55',
                opacity: readonly ? 0.45 : 1,
                cursor: readonly ? "not-allowed" : "pointer",
              }}
            >
              {noteSaving
                ? "Indexing & Embedding..."
                : editingSlug
                  ? "Update Local Note →"
                  : "Save Local Note →"}
            </button>
            {noteMsg && (
              <div className={p.plate} data-local="" role="status" aria-live="polite" style={{ margin: "4px 0 0" }}>
                <p>{noteMsg}</p>
              </div>
            )}
            {notesError && (
              <div className={p.plate} data-hot="" role="alert" style={{ margin: "4px 0 0" }}>
                <p>
                  <b>Notes Error:</b> {notesError}
                </p>
              </div>
            )}
          </form>

          {/* Existing custom notes */}
          <div>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 10 }}>
              <h2 style={{ margin: 0, flex: 1 }} data-local="">
                Stored Private Notes ({notes.length})
              </h2>
              {notes.length > 0 && (
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className={s.miniExportBtn}
                    onClick={() =>
                      downloadText("boresight-notes.md", buildNotesBundleMarkdown(notes))
                    }
                  >
                    Export .md
                  </button>
                  <button
                    type="button"
                    className={s.miniExportBtn}
                    onClick={() =>
                      downloadText("boresight-notes.csv", buildNotesCsv(notes), "text/csv;charset=utf-8")
                    }
                  >
                    Export .csv
                  </button>
                </div>
              )}
            </div>
            <div style={{ marginBottom: 12 }}>
              <input
                type="search"
                value={noteSearch}
                onChange={(e) => setNoteSearch(e.target.value)}
                placeholder="Filter private notes (FTS5 / title / tag)..."
                aria-label="Search custom notes"
                style={{
                  width: "100%",
                  padding: "7px 11px",
                  background: "var(--panel)",
                  border: "1px solid var(--line)",
                  borderRadius: 5,
                  fontSize: "0.84rem",
                }}
              />
            </div>
            {notesLoading ? (
              <SkeletonLines lines={4} />
            ) : notes.length === 0 ? (
              <div className={p.emptyState}>
                <b>No custom notes indexed yet.</b> Add a private pentest note on the left or via{" "}
                <code>boresight add-doc note.md</code>.
              </div>
            ) : (
              notes.map((doc) => (
                <div key={doc.slug} className={s.noteCard}>
                  <div className={s.noteHead}>
                    <strong>{doc.title}</strong>
                    <div className={s.noteActions}>
                      <PinToEngagementBtn
                        compact
                        kind="note"
                        title={doc.title}
                        refId={doc.slug}
                        contentMd={doc.content}
                        payload={{ slug: doc.slug, program: doc.program, vuln_class: doc.vuln_class, tags: doc.tags }}
                        defaultProgram={doc.program || undefined}
                      />
                      <button
                        type="button"
                        onClick={() =>
                          setActiveNote(activeNote?.slug === doc.slug ? null : doc)
                        }
                      >
                        {activeNote?.slug === doc.slug ? "Hide" : "Read"}
                      </button>
                      <button
                        type="button"
                        disabled={readonly}
                        title={readonly ? "Disabled in --readonly mode" : "Edit note"}
                        onClick={() => handleStartEdit(doc)}
                      >
                        Edit
                      </button>
                      {confirmDeleteSlug === doc.slug ? (
                        <>
                          <button
                            type="button"
                            className={s.dangerBtn}
                            onClick={() => handleConfirmDelete(doc.slug)}
                          >
                            Confirm Delete
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteSlug(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          disabled={readonly}
                          title={readonly ? "Disabled in --readonly mode" : "Delete note"}
                          onClick={() => setConfirmDeleteSlug(doc.slug)}
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    <span className={p.badge} data-tone="local">
                      {doc.slug}
                    </span>
                    {doc.program && <span className={p.badge}>{doc.program}</span>}
                    {doc.vuln_class && (
                      <span className={p.badge} data-tone="signal">
                        {doc.vuln_class}
                      </span>
                    )}
                    {doc.content_sha256 && (
                      <span className={p.badge}>sha256:{shortHash(doc.content_sha256, 6, 4)}</span>
                    )}
                    {doc.tags.map((t) => (
                      <span key={t} className={p.badge}>
                        #{t}
                      </span>
                    ))}
                  </div>
                  {activeNote?.slug === doc.slug && (
                    <div className={s.notePreview}>
                      <Writeup linkifyCitations>{doc.content}</Writeup>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </Sheet>
  );
}
