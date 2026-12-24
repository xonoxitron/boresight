import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { SkeletonRows } from "@/components/Skeleton";
import { getPayloads } from "@/lib/api";
import { num } from "@/lib/format";
import type { PayloadTopicSummary, TechniqueSourceSummary } from "@/lib/types";
import p from "@/styles/plain.module.css";

function shortSource(src: string): string {
  if (src === "PayloadsAllTheThings") return "PATT";
  return src;
}

export default function PayloadsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeSource = searchParams.get("source") || "";

  const [total, setTotal] = useState(0);
  const [allTotal, setAllTotal] = useState(0);
  const [topics, setTopics] = useState<PayloadTopicSummary[]>([]);
  const [sources, setSources] = useState<TechniqueSourceSummary[]>([]);
  const [filter, setFilter] = useState(() => searchParams.get("q") || "");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const qParam = searchParams.get("q") || "";
    if (qParam) setFilter(qParam);
  }, [searchParams]);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    getPayloads(activeSource || undefined, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setTotal(res.total);
        setTopics(res.topics);
        if (res.sources.length > 0) {
          setSources(res.sources);
          setAllTotal(res.sources.reduce((acc, s) => acc + s.entries, 0));
        } else if (!activeSource) {
          setAllTotal(res.total);
        }
      })
      .catch((err) => {
        if (!ctrl.signal.aborted && (err as Error)?.name !== "AbortError") setTopics([]);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [activeSource]);

  const selectSource = (src: string) => {
    if (src) setSearchParams({ source: src });
    else setSearchParams({});
  };

  const q = filter.trim().toLowerCase();
  const visible = topics.filter(
    (t) =>
      t.topic.toLowerCase().includes(q) ||
      (t.source && t.source.toLowerCase().includes(q)) ||
      (t.sources && t.sources.some((s) => s.toLowerCase().includes(q))),
  );

  return (
    <Sheet here="payloads" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Knowledge &amp; Payloads
        {activeSource ? ` / ${activeSource}` : ""}
      </p>
      <h1>Knowledge &amp; Payloads Library</h1>
      <p className={p.lede}>
        100% local offensive &amp; purple-team reference corpus spanning PayloadsAllTheThings, MITRE
        ATT&amp;CK / CWE / CAPEC, OWASP CheatSheets &amp; WSTG, HackTricks, GTFOBins, LOLBAS,
        SigmaHQ detection rules, and Exploit-DB.{" "}
        {total > 0
          ? `${num(total)} entries across ${num(topics.length)} topics${
              sources.length > 1 && !activeSource ? ` from ${num(sources.length)} sources` : ""
            }.`
          : ""}{" "}
        For disclosed bypass write-ups, see the <Link to="/bypasses">Defense Bypass Library</Link>.
      </p>

      {sources.length > 0 && (
        <div
          className={p.pick}
          role="group"
          aria-label="Filter knowledge library by source"
          style={{ marginTop: 18, marginBottom: 14 }}
        >
          <button
            type="button"
            aria-pressed={activeSource === ""}
            onClick={() => selectSource("")}
          >
            All ({num(allTotal || total)})
          </button>
          {sources.map((src) => (
            <button
              key={src.source}
              type="button"
              aria-pressed={activeSource.toLowerCase() === src.source.toLowerCase()}
              onClick={() => selectSource(src.source)}
            >
              {src.source} ({num(src.entries)})
            </button>
          ))}
        </div>
      )}

      <div style={{ margin: "12px 0 22px", display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter topics or sources (e.g. SSRF, ATT&CK, CWE-918, WSTG, SigmaHQ, GTFOBins)…"
          aria-label="Filter knowledge topics"
          style={{
            width: "min(480px, 100%)",
            padding: "8px 12px",
            background: "var(--panel)",
            border: "1px solid var(--line)",
            borderRadius: 6,
            fontSize: "0.88rem",
          }}
        />
        {activeSource && (
          <button
            type="button"
            className={p.badge}
            data-tone="signal"
            onClick={() => selectSource("")}
          >
            Source: {activeSource} ✕
          </button>
        )}
      </div>

      {loading ? (
        <SkeletonRows rows={6} />
      ) : visible.length === 0 ? (
        <div className={p.emptyState}>
          {topics.length === 0
            ? activeSource
              ? `No topics indexed under source "${activeSource}".`
              : "No payload or lateral knowledge entries imported yet."
            : `No topic matches "${filter}".`}
        </div>
      ) : (
        <ul className={p.cols}>
          {visible.map((t) => {
            const topicSource = t.source || (t.sources && t.sources.length === 1 ? t.sources[0] : null);
            const href = `/payloads/${encodeURIComponent(t.topic)}${
              activeSource ? `?source=${encodeURIComponent(activeSource)}` : ""
            }`;
            return (
              <li key={`${t.topic}-${topicSource || ""}`}>
                <span style={{ display: "inline-flex", alignItems: "baseline", gap: 6, minWidth: 0 }}>
                  <Link to={href}>{t.topic}</Link>
                  {!activeSource && topicSource && sources.length > 1 && (
                    <span
                      className={p.badge}
                      style={{ fontSize: "0.62rem", padding: "0 5px", lineHeight: "1.45" }}
                    >
                      {shortSource(topicSource)}
                    </span>
                  )}
                </span>
                <small>{num(t.count)}</small>
              </li>
            );
          })}
        </ul>
      )}

      <p className={p.small}>
        100% locally indexed open security references (MIT / CC BY / Apache-2.0 / DRL). Use
        exclusively on authorized targets.
      </p>
    </Sheet>
  );
}
