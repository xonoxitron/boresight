import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { SkeletonRows } from "@/components/Skeleton";
import { getBypasses } from "@/lib/api";
import { num } from "@/lib/format";
import type { BypassesIndex } from "@/lib/types";
import p from "@/styles/plain.module.css";

export default function BypassesPage() {
  const [data, setData] = useState<BypassesIndex | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let live = true;
    getBypasses()
      .then((res) => {
        if (live) setData(res);
      })
      .catch(() => {
        if (live) setData({ total: 0, defences: [] });
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, []);

  return (
    <Sheet here="bypasses" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Bypasses
      </p>
      <h1>Defense Bypass Library</h1>
      <p className={p.lede}>
        Disclosed reports grouped across 18 protection categories: WAFs, CSPs, input sanitisers,
        SSRF allowlists, 2FA, rate limits, and incomplete patches.
        {data && data.total > 0
          ? ` ${num(data.total)} bypass cases indexed across ${data.defences.length} categories.`
          : ""}
      </p>

      <div className={p.acts}>
        <Link to="/?lens=chains" className={p.primary}>
          Inspect Fix-Regression Chains on Atlas
        </Link>
        <Link
          to={`/analyst?prompt=${encodeURIComponent("Summarize the most effective WAF, SSRF allowlist, and parser-differential bypass techniques from disclosed reports.")}`}
          className={p.signal}
        >
          Ask ASMIE About Bypasses →
        </Link>
      </div>

      {loading ? (
        <SkeletonRows rows={6} />
      ) : !data || data.defences.length === 0 ? (
        <div className={p.emptyState}>
          <b>No defense tags indexed yet.</b> Run the corpus indexer after syncing HackerOne write-ups.
        </div>
      ) : (
        <ul className={p.cards}>
          {data.defences.map((d) => (
            <li key={d.id}>
              <Link to={`/bypasses/${encodeURIComponent(d.id)}`}>{d.name}</Link>
              <small>{num(d.count)} reports</small>
              <span>{d.about}</span>
            </li>
          ))}
        </ul>
      )}
    </Sheet>
  );
}
