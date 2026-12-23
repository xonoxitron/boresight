import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { findCvesQuick, getReports, semanticSearch } from "@/lib/api";
import { money, plural } from "@/lib/format";
import type { Model, Node } from "./map/layout";
import type { ReceiptRecord, SemanticHit } from "@/lib/types";
import ReceiptChip from "./ReceiptChip";
import s from "./FindModal.module.css";

type SearchMode = "hybrid" | "semantic" | "lexical";
type Place = { node: Node; title: string; kind: string; meta: string };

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
  if (h.kind === "custom_doc") return `/browse?tab=notes`;
  return `/report/${h.report_id ?? h.id}`;
}

export default function FindModal({
  model,
  onPick,
  onClose,
}: {
  model: Model;
  onPick: (n: Node) => void;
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
  const listRef = useRef<HTMLDivElement>(null);

  const q = query.trim();
  const ready = q.length >= 2;

  const places = useMemo<Place[]>(() => {
    if (!ready) return [];
    const t = q.toLowerCase();
    const hit = (name: string, id = "") =>
      name.toLowerCase().includes(t) || id.toLowerCase() === t;
    return [
      ...model.classes
        .filter((c) => hit(c.name, c.id))
        .slice(0, 2)
        .map((c) => ({ node: c, title: c.name, kind: "Class", meta: plural(c.count, "report") })),
      ...model.weaks
        .filter((w) => hit(w.name))
        .sort((a, b) => b.count - a.count)
        .slice(0, 3)
        .map((w) => ({
          node: w,
          title: w.name,
          kind: "Weakness",
          meta: `${plural(w.count, "report")} in ${w.cls.name}`,
        })),
      ...model.progs
        .filter((p) => hit(p.name))
        .slice(0, 3)
        .map((p) => ({ node: p, title: p.name, kind: "Program", meta: plural(p.count, "report") })),
    ];
  }, [q, ready, model]);

  useEffect(() => {
    if (!ready) {
      setLoading(false);
      return;
    }
    let live = true;
    setLoading(true);
    const timer = setTimeout(async () => {
      try {
        const [semRes, cveRows] = await Promise.all([
          semanticSearch({ query: q, scope: "all", mode, limit: 16 }).catch(async () => {
            const lex = await getReports({ q, limit: 16 });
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
          findCvesQuick(q),
        ]);
        if (!live) return;
        setHits({
          q,
          mode,
          effectiveMode: semRes.effective_mode,
          total: semRes.total,
          rows: semRes.results,
          receipt: semRes.receipt,
        });
        setCves({ q, rows: cveRows });
      } finally {
        if (live) setLoading(false);
      }
    }, 180);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [q, mode, ready]);

  const rows = ready && hits?.q === q ? hits.rows : [];
  const cveRows = ready && cves?.q === q ? cves.rows.slice(0, 6) : [];
  const totalItems = places.length + rows.length + cveRows.length;
  const active = Math.min(at, Math.max(0, totalItems - 1));

  const openIndex = (i: number) => {
    if (i < places.length) {
      onPick(places[i].node);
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
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = totalItems
        ? (active + (e.key === "ArrowDown" ? 1 : totalItems - 1)) % totalItems
        : 0;
      setAt(next);
      listRef.current?.querySelector(`[data-i="${next}"]`)?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && totalItems) {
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
      aria-label="Global Boresight Search"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={s.box}>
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
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setAt(0);
            }}
            onKeyDown={onKey}
            placeholder="Hybrid vector + FTS5 search across reports, ATT&CK, CWE, OWASP, HackTricks, SigmaHQ, CVEs, notes…"
            aria-label="Search Boresight knowledge base"
          />
          <div className={s.modes} role="group" aria-label="Search mode">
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
          <button type="button" className={s.esc} onClick={onClose}>
            Esc
          </button>
        </div>

        <div className={s.list} ref={listRef}>
          {!ready && (
            <div className={s.hint}>
              <p>
                Jump directly to any class, weakness, or program on the radial dial, or run 100% local
                Int8-vector + FTS5 BM25 RRF search across disclosed reports, write-up passages, MITRE
                ATT&amp;CK/CWE/CAPEC, OWASP WSTG/CheatSheets, HackTricks, GTFOBins/LOLBAS, SigmaHQ,
                Exploit-DB, PayloadsAllTheThings, CVEs, and custom notes.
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

          {places.length > 0 && <h3>On the Atlas Dial</h3>}
          {places.map((p, i) => (
            <button
              key={p.kind + p.title}
              type="button"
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

          {ready && (
            <h3>
              <span>
                {loading
                  ? `Searching (${mode})…`
                  : hits?.q === q
                    ? `${plural(hits.total, "match")} · ${hits.effectiveMode || mode}`
                    : "Corpus"}
              </span>
            </h3>
          )}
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
                type="button"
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

          {cveRows.length > 0 && <h3>CVEs</h3>}
          {cveRows.map((c, n) => {
            const idx = places.length + rows.length + n;
            return (
              <button
                key={c.id}
                type="button"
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

          {ready && !loading && totalItems === 0 && (
            <p className={s.none}>
              No local matches for “{q}”. Try switching mode (Hybrid / Lexical) or fewer keywords.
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
            <span>100% Local Int8 + FTS5</span>
          </div>
          {hits?.receipt && <ReceiptChip receipt={hits.receipt} />}
        </div>
      </div>
    </div>
  );
}
