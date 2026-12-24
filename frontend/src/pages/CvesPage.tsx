import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars, { Sev } from "@/components/Bars";
import { SkeletonRows } from "@/components/Skeleton";
import { findCvesQuick, getCvesList } from "@/lib/api";
import { num } from "@/lib/format";
import type { CveDetail } from "@/lib/types";
import p from "@/styles/plain.module.css";

const PAGE_SIZE = 40;

export default function CvesPage() {
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [stats, setStats] = useState({
    registered: 0,
    total: 0,
    with_check: 0,
    exploited: 0,
    exploited_with_check: 0,
  });
  const [rows, setRows] = useState<CveDetail[]>([]);
  const [totalFiltered, setTotalFiltered] = useState(0);
  const [products, setProducts] = useState<{ product: string; count: number }[]>([]);

  // Interactive full-corpus filters
  const [kevOnly, setKevOnly] = useState(true);
  const [withCheckOnly, setWithCheckOnly] = useState(true);
  const [severity, setSeverity] = useState("");
  const [productFilter, setProductFilter] = useState("");

  const [techQ, setTechQ] = useState("");
  const [searchHits, setSearchHits] = useState<
    { id: string; title: string | null; cvss: number | null; product: string | null; kev: number }[] | null
  >(null);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    getCvesList(
      {
        kev: kevOnly || undefined,
        with_check: withCheckOnly || undefined,
        severity: severity || undefined,
        product: productFilter || undefined,
        offset: 0,
        limit: PAGE_SIZE,
      },
      ctrl.signal,
    )
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setStats(res.stats);
        setRows(res.rows);
        setTotalFiltered(res.total);
        if (res.products.length > 0) setProducts(res.products);
      })
      .catch(() => {})
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [kevOnly, withCheckOnly, severity, productFilter]);

  useEffect(() => {
    const q = techQ.trim();
    if (q.length < 2) {
      setSearchHits(null);
      return;
    }
    const ctrl = new AbortController();
    const t = setTimeout(() => {
      findCvesQuick(q, ctrl.signal)
        .then((res) => {
          if (!ctrl.signal.aborted) setSearchHits(res);
        })
        .catch(() => {});
    }, 200);
    return () => {
      clearTimeout(t);
      ctrl.abort();
    };
  }, [techQ]);

  const handleLoadMore = async () => {
    if (loadingMore || rows.length >= totalFiltered) return;
    setLoadingMore(true);
    try {
      const res = await getCvesList({
        kev: kevOnly || undefined,
        with_check: withCheckOnly || undefined,
        severity: severity || undefined,
        product: productFilter || undefined,
        offset: rows.length,
        limit: PAGE_SIZE,
      });
      setRows((prev) => {
        const seen = new Set(prev.map((c) => c.id));
        return [...prev, ...res.rows.filter((c) => !seen.has(c.id))];
      });
      setTotalFiltered(res.total);
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <Sheet here="cves" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / CVEs
      </p>
      <h1>CVE Intelligence Library</h1>
      <p className={p.lede}>
        Sparse Nuclei CVE checks paired with CISA KEV exploitation status and FIRST EPSS 30-day
        exploitation likelihood, 100% locally indexed. Always confirm with its check on an
        authorized target before reporting.
      </p>

      <div className={p.acts}>
        <Link className={p.primary} to="/?lens=cves">
          Open CVE Risk Matrix on Command Deck
        </Link>
        <Link
          className={p.signal}
          to={`/analyst?prompt=${encodeURIComponent("Match technologies (e.g. Grafana 8.3.0, Apache 2.4.49, Confluence) against local CISA KEV and Nuclei checks.")}`}
        >
          Correlate Stack CVEs in Workbench →
        </Link>
      </div>

      <div style={{ margin: "18px 0 10px", display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
        <input
          value={techQ}
          onChange={(e) => setTechQ(e.target.value)}
          placeholder="Quick CVE / product lookup (e.g. CVE-2021-44228, gitlab, grafana, wordpress)..."
          aria-label="Search CVEs"
          style={{
            flex: "1 1 320px",
            maxWidth: 480,
            padding: "9px 12px",
            background: "var(--panel)",
            border: "1px solid var(--line)",
            borderRadius: 6,
            fontSize: "0.9rem",
          }}
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Filter CVEs by severity"
          style={{
            height: 38,
            padding: "0 10px",
            background: "var(--panel)",
            border: "1px solid var(--line)",
            borderRadius: 6,
            fontSize: "0.82rem",
          }}
        >
          <option value="">Any Severity</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      <div className={p.pick} role="group" aria-label="CVE catalog filters">
        <button type="button" aria-pressed={kevOnly} onClick={() => setKevOnly((v) => !v)}>
          CISA KEV Only
        </button>
        <button type="button" aria-pressed={withCheckOnly} onClick={() => setWithCheckOnly((v) => !v)}>
          With Nuclei Check
        </button>
        {(kevOnly || withCheckOnly || severity || productFilter) && (
          <button
            type="button"
            onClick={() => {
              setKevOnly(false);
              setWithCheckOnly(false);
              setSeverity("");
              setProductFilter("");
            }}
          >
            Show All CVEs
          </button>
        )}
        {productFilter && (
          <button type="button" aria-pressed="true" onClick={() => setProductFilter("")}>
            Product: {productFilter} ×
          </button>
        )}
      </div>

      {searchHits && (
        <section>
          <h2>Matches for &ldquo;{techQ}&rdquo; ({searchHits.length})</h2>
          {searchHits.length === 0 ? (
            <p style={{ color: "var(--dim)" }}>No CVEs matched.</p>
          ) : (
            <ol className={p.reports}>
              {searchHits.map((c) => (
                <li key={c.id}>
                  <Sev level={c.kev ? "critical" : c.cvss && c.cvss >= 7 ? "high" : "medium"} />
                  <div>
                    <Link to={`/cve/${encodeURIComponent(c.id)}`}>{c.title || c.id}</Link>
                    <small>
                      {[c.id, c.kev ? "CISA KEV" : null, c.product].filter(Boolean).join(" · ")}
                    </small>
                  </div>
                  <span className={p.num}>{c.cvss != null ? <><i>CVSS</i> {c.cvss}</> : null}</span>
                  <span className={p.num} data-hot={c.kev ? "" : undefined}>
                    {c.kev ? "KEV" : ""}
                  </span>
                </li>
              ))}
            </ol>
          )}
        </section>
      )}

      {loading && rows.length === 0 ? (
        <SkeletonRows rows={6} />
      ) : stats.total === 0 && stats.registered === 0 ? (
        <div className={p.emptyState}>No CVE feeds imported yet.</div>
      ) : (
        <>
          <div className={p.facts}>
            <div>
              <b>{num(stats.registered)}</b>
              <span>registered CVEs</span>
            </div>
            <div>
              <b>{num(stats.with_check)}</b>
              <span>with Nuclei check</span>
            </div>
            <div>
              <b data-hot="">{num(stats.exploited)}</b>
              <span>CISA KEV exploited</span>
            </div>
            <div>
              <b data-signal="">{num(stats.exploited_with_check)}</b>
              <span>KEV + ready check</span>
            </div>
          </div>

          <h2 data-kev={kevOnly ? "" : undefined}>
            {kevOnly && withCheckOnly
              ? "Recently Listed CISA KEV With Ready Checks"
              : `Filtered CVE Records (${num(totalFiltered)})`}
          </h2>
          {rows.length === 0 ? (
            <div className={p.emptyState}>No CVEs matched the active filter set.</div>
          ) : (
            <>
              <ol className={p.reports}>
                {rows.map((c) => (
                  <li key={c.id}>
                    <Sev level={c.severity} />
                    <div>
                      <Link to={`/cve/${encodeURIComponent(c.id)}`}>{c.name || c.title || c.id}</Link>
                      <small>
                        {[
                          c.id,
                          c.kev_added ? `KEV ${c.kev_added}` : null,
                          c.kev_ransomware ? "ransomware campaign" : null,
                          c.product,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </small>
                    </div>
                    <span className={p.num}>
                      {c.cvss ? (
                        <>
                          <i>CVSS</i> {c.cvss}
                        </>
                      ) : null}
                    </span>
                    <span className={p.num} data-hot={c.epss && c.epss >= 0.1 ? "" : undefined}>
                      {c.epss != null ? (
                        <>
                          {Math.round(c.epss * 1000) / 10}% <i>EPSS</i>
                        </>
                      ) : null}
                    </span>
                  </li>
                ))}
              </ol>
              {rows.length < totalFiltered && (
                <div className={p.acts} style={{ marginTop: 18 }}>
                  <button type="button" disabled={loadingMore} onClick={handleLoadMore}>
                    {loadingMore
                      ? "Loading more CVEs..."
                      : `Load more (${num(rows.length)} of ${num(totalFiltered)} shown)`}
                  </button>
                </div>
              )}
            </>
          )}

          {products.length > 0 && (
            <>
              <h2>Products With Most Nuclei Checks</h2>
              <Bars
                rows={products.slice(0, 20).map((pr) => ({
                  name: pr.product.replace(/_/g, " "),
                  count: pr.count,
                  onClick: () => setProductFilter(pr.product),
                }))}
              />
            </>
          )}
        </>
      )}
    </Sheet>
  );
}
