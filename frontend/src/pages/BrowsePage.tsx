import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import ReportList, { StatusFilter } from "@/components/ReportList";
import { Sev } from "@/components/Bars";
import Writeup from "@/components/Writeup";
import ReceiptChip from "@/components/ReceiptChip";
import { SkeletonLines, SkeletonRows } from "@/components/Skeleton";
import {
  createCustomDoc,
  deleteCustomDoc,
  getCustomDocs,
  getReports,
  semanticSearch,
} from "@/lib/api";
import { money, num, shortHash } from "@/lib/format";
import { CLASSES, SEVERITIES } from "@/lib/taxonomy";
import type { CustomDoc, ReceiptRecord, ReportListItem, SemanticHit } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./BrowsePage.module.css";

type SearchMode = "hybrid" | "semantic" | "lexical";

export default function BrowsePage() {
  const [searchParams, setSearchParams] = useSearchParams();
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
  const [total, setTotal] = useState(0);
  const [rows, setRows] = useState<ReportListItem[]>([]);
  const [semHits, setSemHits] = useState<SemanticHit[] | null>(null);
  const [receipt, setReceipt] = useState<ReceiptRecord | null>(null);
  const [effectiveMode, setEffectiveMode] = useState<string>("");

  // Custom notes state
  const [notes, setNotes] = useState<CustomDoc[]>([]);
  const [noteSearch, setNoteSearch] = useState("");
  const [notesLoading, setNotesLoading] = useState(false);
  const [activeNote, setActiveNote] = useState<CustomDoc | null>(null);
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

  // Fetch reports or semantic hits
  useEffect(() => {
    if (tab !== "reports") return;
    let live = true;
    setLoading(true);
    const useVector = debouncedQ.length >= 2 && (mode === "hybrid" || mode === "semantic");
    if (useVector) {
      semanticSearch({
        query: debouncedQ,
        scope,
        mode,
        alpha,
        topic: cls || undefined,
        program: program.trim() || undefined,
        min_severity: minSev || undefined,
        status: status || undefined,
        limit: 40,
      })
        .then((res) => {
          if (!live) return;
          setSemHits(res.results);
          setTotal(res.total);
          setReceipt(res.receipt ?? null);
          setEffectiveMode(res.effective_mode || mode);
          setRows([]);
        })
        .catch(() => {
          if (!live) return;
          // Graceful fallback to lexical /api/reports
          getReports({
            q: debouncedQ,
            cls: cls || undefined,
            program: program.trim() || undefined,
            min_severity: minSev || undefined,
            min_bounty: Number(minBounty) || undefined,
            status: status || undefined,
            sort,
            limit: 40,
          }).then((lex) => {
            if (!live) return;
            setSemHits(null);
            setRows(lex.rows);
            setTotal(lex.total);
            setEffectiveMode("lexical-fallback");
          });
        })
        .finally(() => {
          if (live) setLoading(false);
        });
    } else {
      getReports({
        q: debouncedQ || undefined,
        cls: cls || undefined,
        program: program.trim() || undefined,
        min_severity: minSev || undefined,
        min_bounty: Number(minBounty) || undefined,
        status: status || undefined,
        sort,
        limit: 50,
      })
        .then((res) => {
          if (!live) return;
          setSemHits(null);
          setReceipt(null);
          setEffectiveMode("lexical");
          setRows(res.rows);
          setTotal(res.total);
        })
        .catch(() => {
          if (live) {
            setRows([]);
            setTotal(0);
          }
        })
        .finally(() => {
          if (live) setLoading(false);
        });
    }
    return () => {
      live = false;
    };
  }, [tab, debouncedQ, mode, scope, alpha, cls, program, minSev, minBounty, status, sort]);

  const loadNotes = useCallback((q = "") => {
    setNotesLoading(true);
    getCustomDocs(q)
      .then((list) => setNotes(list))
      .catch(() => setNotes([]))
      .finally(() => setNotesLoading(false));
  }, []);

  useEffect(() => {
    if (tab !== "notes") return;
    const t = setTimeout(() => loadNotes(noteSearch.trim()), 180);
    return () => clearTimeout(t);
  }, [tab, noteSearch, loadNotes]);

  const handleCreateNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteTitle.trim() || !noteContent.trim() || noteSaving) return;
    setNoteSaving(true);
    setNoteMsg(null);
    const slug =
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
      setNoteTitle("");
      setNoteSlug("");
      setNoteProgram("");
      setNoteClass("");
      setNoteTags("");
      setNoteContent("");
      setNoteMsg("Saved, FTS5-indexed, and embedded into local SQLite.");
      loadNotes();
    } catch (err) {
      setNoteMsg(err instanceof Error ? err.message : "Failed to save note");
    } finally {
      setNoteSaving(false);
    }
  };

  const handleFileUpload = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === "string" ? reader.result : "";
      setNoteContent(txt);
      if (!noteTitle) setNoteTitle(file.name.replace(/\.(md|txt)$/i, ""));
    };
    reader.readAsText(file);
  };

  const switchTab = (next: "reports" | "notes") => {
    setTab(next);
    setSearchParams(next === "notes" ? { tab: "notes" } : {});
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
          Custom Notes ({notes.length})
        </button>
      </div>

      {tab === "reports" ? (
        <>
          <div className={s.searchBar}>
            <input
              className={s.searchInput}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search write-ups & titles (e.g. 'bypass SSRF allowlist via redirect', 'GraphQL IDOR')…"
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
              placeholder="Program filter…"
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
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <span className={p.badge}>
                {loading ? "Querying…" : `${num(total)} matches · ${effectiveMode || mode}`}
              </span>
              {receipt && <ReceiptChip receipt={receipt} />}
            </div>
          </div>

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
                          ? `/browse?tab=notes`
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
            <ReportList rows={rows} />
          )}
        </>
      ) : (
        <div className={s.notesGrid}>
          {/* Composer for local private Markdown notes */}
          <form className={s.noteForm} onSubmit={handleCreateNote}>
            <h2 style={{ margin: "0 0 4px" }} data-local="">
              Index Private Research Note
            </h2>
            <p style={{ fontSize: "0.84rem", color: "var(--dim)", margin: 0 }}>
              Stored locally in <code>custom_docs</code> + FTS5 + Int8 vector table. Searchable via
              Hybrid Search, MCP, SDK, and ASMIE Analyst without polluting HackerOne corpus stats.
            </p>
            <div>
              <label htmlFor="n-title">Title *</label>
              <input
                id="n-title"
                required
                value={noteTitle}
                onChange={(e) => setNoteTitle(e.target.value)}
                placeholder="e.g. Internal OAuth state fixation bypass note"
              />
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div>
                <label htmlFor="n-slug">Slug (optional)</label>
                <input
                  id="n-slug"
                  value={noteSlug}
                  onChange={(e) => setNoteSlug(e.target.value)}
                  placeholder="auto-generated if empty"
                />
              </div>
              <div>
                <label htmlFor="n-prog">Program / Engagement</label>
                <input
                  id="n-prog"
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
                <select id="n-sev" value={noteSev} onChange={(e) => setNoteSev(e.target.value)}>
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
                value={noteTags}
                onChange={(e) => setNoteTags(e.target.value)}
                placeholder="oauth, waf, bypass, internal"
              />
            </div>
            <div>
              <label htmlFor="n-file">Import Markdown File (.md / .txt)</label>
              <input
                id="n-file"
                type="file"
                accept=".md,.txt,text/markdown,text/plain"
                onChange={(e) => handleFileUpload(e.target.files?.[0])}
              />
            </div>
            <div>
              <label htmlFor="n-body">Markdown Content *</label>
              <textarea
                id="n-body"
                required
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Write reproduction notes, HTTP requests, bypass observations…"
              />
            </div>
            <button
              type="submit"
              disabled={noteSaving || !noteTitle.trim() || !noteContent.trim()}
              style={{
                height: 38,
                borderRadius: 6,
                background: "var(--local)",
                color: "var(--bg)",
                fontWeight: 500,
                fontSize: "0.84rem",
                fontVariationSettings: '"MONO" 0.55',
              }}
            >
              {noteSaving ? "Indexing & Embedding…" : "Save Local Note →"}
            </button>
            {noteMsg && (
              <div className={p.plate} data-local="" style={{ margin: "4px 0 0" }}>
                <p>{noteMsg}</p>
              </div>
            )}
          </form>

          {/* Existing custom notes */}
          <div>
            <h2 style={{ marginTop: 0 }} data-local="">
              Stored Private Notes ({notes.length})
            </h2>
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
                        onClick={async () => {
                          await deleteCustomDoc(doc.slug).catch(() => {});
                          if (activeNote?.slug === doc.slug) setActiveNote(null);
                          loadNotes();
                        }}
                      >
                        Delete
                      </button>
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
