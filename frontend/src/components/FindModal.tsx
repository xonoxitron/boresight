import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { findCvesQuick, getReports, semanticSearch } from "@/lib/api";
import { money, plural } from "@/lib/format";
import { useFocusTrap } from "@/lib/useFocusTrap";
import type { Graph, ReceiptRecord, SemanticHit } from "@/lib/types";
import ReceiptChip from "./ReceiptChip";
import s from "./FindModal.module.css";

type SearchMode = "hybrid" | "semantic" | "lexical";

export type FindPickTarget =
  | { kind: "class"; id: string; name: string }
  | { kind: "weakness"; classId: string; name: string }
  | { kind: "program"; name: string };

type Place = { target: FindPickTarget; title: string; kind: string; meta: string };

const TRY = [
  "bypass SSRF IPv4 allowlist via redirect",
  "oauth redirect_uri takeover",
  "graphql introspection IDOR",
  "race condition coupon balance",
  "CVE-2021-41773",
];

function hitHref(h: SemanticHit): string {
  if (h.kind === "cve") return `/cve/${encodeURIComponent(String(h.id))}`;
  if (h.kind === "technique" && h.topic) {
    return `/payloads/${encodeURIComponent(h.topic)}${h.source ? `?source=${encodeURIComponent(h.source)}` : ""}`;
  }
  if (h.kind === "custom_doc") {
    const slug = h.slug || String(h.id);
    return `/browse?tab=notes&note=${encodeURIComponent(slug)}`;
  }
  return `/report/${h.report_id ?? h.id}`;
}

export default function FindModal({
  graph,
  onPick,
  onClose,
}: {
  graph: Graph;
  onPick: (target: FindPickTarget) => void;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<SearchMode>("hybrid");
  const [loading, setLoading] = useState(false);
  const [hits, setHits] = useState<{
    q: string;
    mode: SearchMode;
    effectiveMode?: string;
    total: number;
    rows: SemanticHit[];
    receipt?: ReceiptRecord | null;
  } | null>(null);
  const [cves, setCves] = useState<{
    q: string;
    rows: { id: string; title: string | null; cvss: number | null; product: string | null; kev: number }[];
  } | null>(null);
  const [at, setAt] = useState(0);
  const boxRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useFocusTrap(boxRef, true, onClose);

  const q = query.trim();
  const ready = q.length >= 2;

  const places = useMemo<Place[]>(() => {
    if (!ready) return [];
    const t = q.toLowerCase();
    const hit = (name: string, id = "") =>
      name.toLowerCase().includes(t) || id.toLowerCase() === t;

    const weakMatches: Place[] = [];
    for (const c of graph.classes) {
      for (const w of c.weaknesses) {
        if (hit(w.name)) {
          weakMatches.push({
            target: { kind: "weakness", classId: c.id, name: w.name },
            title: w.name,
            kind: "Weakness",
            meta: `${plural(w.count, "report")} in ${c.name}`,
          });
        }
      }
    }
    weakMatches.sort((a, b) => {
      const ca = parseInt(a.meta.replace(/,/g, ""), 10) || 0;
      const cb = parseInt(b.meta.replace(/,/g, ""), 10) || 0;
      return cb - ca;
    });

    return [
      ...graph.classes
        .filter((c) => hit(c.name, c.id))
        .slice(0, 3)
        .map((c) => ({
          target: { kind: "class", id: c.id, name: c.name } as FindPickTarget,
          title: c.name,
          kind: "Class",
          meta: plural(c.count, "report"),
        })),
      ...weakMatches.slice(0, 3),
      ...graph.topPrograms
        .filter((p) => hit(p.name))
        .slice(0, 3)
        .map((p) => ({
          target: { kind: "program", name: p.name } as FindPickTarget,
          title: p.name,
          kind: "Program",
          meta: plural(p.count, "report"),
        })),
    ];
  }, [q, ready, graph]);

  useEffect(() => {
    if (!ready) {
      setLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    const timer = setTimeout(async () => {
      try {
        const [semRes, cveRows] = await Promise.all([
          semanticSearch({ query: q, scope: "all", mode, limit: 16 }, ctrl.signal).catch(async (err) => {
            if ((err as Error)?.name === "AbortError") throw err;
            const lex = await getReports({ q, limit: 16 }, ctrl.signal);
            return {
              query: q,
              mode: "lexical" as const,
              effective_mode: "lexical",
              scope: "reports",
              total: lex.total,
              results: lex.rows.map((r) => ({
                kind: "report" as const,
                id: r.id,
                report_id: r.id,
                title: r.title,
                program: r.program_name ?? r.program,
                weakness: r.weakness,
                severity: r.severity,
                bounty: r.bounty,
                votes: r.votes,
                substate: r.substate,
                score: r.votes,
              })),
              receipt: null,
            };
          }),
          findCvesQuick(q, ctrl.signal),
        ]);
        if (ctrl.signal.aborted) return;
        setHits({
          q,
          mode,
          effectiveMode: semRes.effective_mode,
          total: semRes.total,
          rows: semRes.results,
          receipt: semRes.receipt,
        });
        setCves({ q, rows: cveRows });
      } catch (err) {
        if ((err as Error)?.name === "AbortError") return;
      } finally {
        if (!ctrl.signal.aborted) setLoading(false);
      }
    }, 180);
    return () => {
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [q, mode, ready]);

  const rows = ready && hits?.q === q && hits?.mode === mode ? hits.rows : [];
  const cveRows = ready && cves?.q === q ? cves.rows.slice(0, 6) : [];
  const totalItems = places.length + rows.length + cveRows.length;
  const active = Math.min(at, Math.max(0, totalItems - 1));
  const activeOptionId = totalItems > 0 ? `find-opt-${active}` : undefined;

  const openIndex = (i: number) => {
    if (i < places.length) {
      onPick(places[i].target);
      onClose();
      return;
    }
    const rIdx = i - places.length;
    if (rIdx < rows.length) {
      onClose();
      navigate(hitHref(rows[rIdx]));
      return;
    }
    const cIdx = rIdx - rows.length;
    if (cveRows[cIdx]) {
      onClose();
      navigate(`/cve/${encodeURIComponent(cveRows[cIdx].id)}`);
    }
  };

  const onKey = (e: React.KeyboardEvent) => {
    const targetTag = (e.target as HTMLElement | null)?.tagName;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (!totalItems) return;
      e.preventDefault();
      const next = (active + (e.key === "ArrowDown" ? 1 : totalItems - 1)) % totalItems;
      setAt(next);
      listRef.current?.querySelector(`[data-i="${next}"]`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && totalItems && targetTag !== "BUTTON") {
      e.preventDefault();
      openIndex(active);
    } else if (e.key === "Escape") {
      onClose();
    }
  };

  return (
    <div
      className={s.backdrop}
      role="dialog"
      aria-modal="true"
      aria-label="Global Boresight Search"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={s.box} ref={boxRef} tabIndex={-1} onKeyDown={onKey}>
        <div className={s.bar}>
          <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            aria-hidden="true"
          >
            <circle cx="11" cy="11" r="7" />
            <path d="M16.5 16.5L21 21" />
          </svg>
          <input
            data-autofocus=""
            role="combobox"
            aria-expanded={ready && totalItems > 0}
            aria-controls={ready && totalItems > 0 ? "find-modal-listbox" : undefined}
            aria-autocomplete="list"
            aria-activedescendant={activeOptionId}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setAt(0);
            }}
            placeholder="Hybrid vector + FTS5 search across reports, ATT&CK, CWE, OWASP, HackTricks, SigmaHQ, CVEs, notes..."
            aria-label="Search Boresight knowledge base"
          />
          <div className={s.modes} role="group" aria-label="Search mode">
            {(["hybrid", "semantic", "lexical"] as SearchMode[]).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => {
                  setMode(m);
                  setAt(0);
                }}
              >
                {m[0].toUpperCase() + m.slice(1)}
              </button>
            ))}
          </div>
          <button type="button" className={s.esc} onClick={onClose} aria-label="Esc: Close search">
            Esc
          </button>
        </div>

        <div className={s.list} ref={listRef}>
          {!ready && (
            <div className={s.hint}>
              <p>
                Jump directly to any class, weakness, or program on the Command Deck, or run 100%
                local Int8-vector + FTS5 BM25 RRF search across disclosed reports, write-up passages,
                MITRE ATT&amp;CK/CWE/CAPEC, OWASP WSTG/CheatSheets, HackTricks, GTFOBins/LOLBAS,
                SigmaHQ, Exploit-DB, PayloadsAllTheThings, CVEs, and custom notes.
              </p>
              <div>
                {TRY.map((t) => (
                  <button key={t} type="button" onClick={() => setQuery(t)}>
                    {t}
                  </button>
                ))}
              </div>
            </div>
          )}

          {ready && totalItems > 0 && (
            <div id="find-modal-listbox" role="listbox" aria-label="Search results">
              {places.length > 0 && <h3 role="presentation">On the Command Deck</h3>}
              {places.map((p, i) => (
                <button
                  key={p.kind + p.title}
                  id={`find-opt-${i}`}
                  type="button"
                  role="option"
                  aria-selected={i === active}
                  data-i={i}
                  className={`${s.item} ${i === active ? s.on : ""}`}
                  onMouseMove={() => {
                    if (i !== active) setAt(i);
                  }}
                  onClick={() => openIndex(i)}
                >
                  <span>
                    <i>{p.kind}</i>
                    {p.title}
                  </span>
                  <small>{p.meta}</small>
                </button>
              ))}

              <h3 role="presentation">
                <span aria-live="polite">
                  {loading
                    ? `Searching (${mode})...`
                    : hits?.q === q && hits?.mode === mode
                      ? `${plural(hits.total, "match")} · ${hits.effectiveMode || mode}`
                      : "Corpus"}
                </span>
              </h3>
              {rows.map((h, n) => {
                const idx = places.length + n;
                const kindLabel =
                  h.kind === "custom_doc"
                    ? "Note"
                    : h.kind === "technique"
                      ? h.source || "Payload"
                      : h.kind === "section"
                        ? "Passage"
                        : h.kind === "cve"
                          ? "CVE"
                          : "Report";
                return (
                  <button
                    key={`${h.kind}-${h.id}-${n}`}
                    id={`find-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={idx === active}
                    data-i={idx}
                    className={`${s.item} ${idx === active ? s.on : ""}`}
                    onMouseMove={() => {
                      if (idx !== active) setAt(idx);
                    }}
                    onClick={() => openIndex(idx)}
                  >
                    <span>
                      <i
                        data-kind={
                          h.kind === "custom_doc" || h.kind === "technique"
                            ? "local"
                            : h.kind === "cve"
                              ? "kev"
                              : undefined
                        }
                      >
                        {kindLabel}
                      </i>
                      {h.title}
                    </span>
                    {h.snippet && <span className={s.snippet}>{h.snippet}</span>}
                    <small>
                      {[
                        h.report_id ? `#${h.report_id}` : h.kind === "report" ? `#${h.id}` : null,
                        h.kind === "technique" ? h.topic : null,
                        h.program,
                        h.weakness,
                        h.severity && h.severity !== "none" ? h.severity : null,
                        money(h.bounty),
                        typeof h.semantic_score === "number"
                          ? `cos ${h.semantic_score.toFixed(3)}`
                          : typeof h.rrf_score === "number"
                            ? `rrf ${h.rrf_score.toFixed(4)}`
                            : null,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </small>
                  </button>
                );
              })}

              {cveRows.length > 0 && <h3 role="presentation">CVEs</h3>}
              {cveRows.map((c, n) => {
                const idx = places.length + rows.length + n;
                return (
                  <button
                    key={c.id}
                    id={`find-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={idx === active}
                    data-i={idx}
                    className={`${s.item} ${idx === active ? s.on : ""}`}
                    onMouseMove={() => {
                      if (idx !== active) setAt(idx);
                    }}
                    onClick={() => openIndex(idx)}
                  >
                    <span>
                      <i data-kind={c.kev ? "kev" : undefined}>{c.kev ? "KEV" : "CVE"}</i>
                      {c.title || c.id}
                    </span>
                    <small>
                      {[
                        c.title ? c.id : null,
                        c.kev ? "exploited in the wild" : null,
                        c.cvss != null ? `CVSS ${c.cvss}` : null,
                        c.product,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </small>
                  </button>
                );
              })}
            </div>
          )}

          {ready && loading && totalItems === 0 && (
            <p className={s.none} role="status" aria-live="polite">
              Searching ({mode})...
            </p>
          )}

          {ready && !loading && totalItems === 0 && (
            <p className={s.none} role="status">
              No local matches for &ldquo;{q}&rdquo;. Try switching mode (Hybrid / Lexical) or fewer
              keywords.
            </p>
          )}
        </div>

        <div className={s.foot}>
          <div className={s.footLeft}>
            <span>
              <kbd>↑</kbd>
              <kbd>↓</kbd> navigate
            </span>
            <span>
              <kbd>Enter</kbd> open
            </span>
            <span>
              <kbd>Cmd/Ctrl+K</kbd> search
            </span>
            <span>100% Local Int8 + FTS5</span>
          </div>
          {hits?.receipt && <ReceiptChip receipt={hits.receipt} />}
        </div>
      </div>
    </div>
  );
}
