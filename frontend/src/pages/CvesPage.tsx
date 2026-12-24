import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars, { Sev } from "@/components/Bars";
import { SkeletonRows } from "@/components/Skeleton";
import { findCvesQuick, getCvesOverview } from "@/lib/api";
import { num } from "@/lib/format";
import type { CveDetail } from "@/lib/types";
import p from "@/styles/plain.module.css";

export default function CvesPage() {
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState({
    registered: 0,
    total: 0,
    with_check: 0,
    exploited: 0,
    exploited_with_check: 0,
  });
  const [recent, setRecent] = useState<CveDetail[]>([]);
  const [products, setProducts] = useState<{ product: string; count: number }[]>([]);

  const [techQ, setTechQ] = useState("");
  const [searchHits, setSearchHits] = useState<
    { id: string; title: string | null; cvss: number | null; product: string | null; kev: number }[] | null
  >(null);

  useEffect(() => {
    let live = true;
    getCvesOverview()
      .then((res) => {
        if (!live) return;
        setStats(res.stats);
        setRecent(res.recent);
        setProducts(res.products);
      })
      .catch(() => {})
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    const q = techQ.trim();
    if (q.length < 2) {
      setSearchHits(null);
      return;
    }
    let live = true;
    const t = setTimeout(() => {
      findCvesQuick(q).then((rows) => {
        if (live) setSearchHits(rows);
      });
    }, 200);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [techQ]);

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

      <div style={{ margin: "18px 0 8px" }}>
        <input
          value={techQ}
          onChange={(e) => setTechQ(e.target.value)}
          placeholder="Quick CVE / product lookup (e.g. CVE-2021-44228, gitlab, grafana, wordpress)…"
          aria-label="Search CVEs"
          style={{
            width: "min(480px, 100%)",
            padding: "9px 12px",
            background: "var(--panel)",
            border: "1px solid var(--line)",
            borderRadius: 6,
            fontSize: "0.9rem",
          }}
        />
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

      {loading ? (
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

          {recent.length > 0 && (
            <>
              <h2 data-kev="">Recently Listed CISA KEV With Ready Checks</h2>
              <ol className={p.reports}>
                {recent.map((c) => (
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
            </>
          )}

          {products.length > 0 && (
            <>
              <h2>Products With Most Nuclei Checks</h2>
              <Bars
                rows={products.slice(0, 30).map((pr) => ({
                  name: pr.product.replace(/_/g, " "),
                  count: pr.count,
                  onClick: () => setTechQ(pr.product.replace(/_/g, " ")),
                }))}
              />
            </>
          )}
        </>
      )}
    </Sheet>
  );
}
