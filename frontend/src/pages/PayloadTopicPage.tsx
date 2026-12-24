import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { SkeletonLines } from "@/components/Skeleton";
import Writeup from "@/components/Writeup";
import { getPayloadTopic } from "@/lib/api";
import { classPath } from "@/lib/format";
import type { PayloadPassage } from "@/lib/types";
import p from "@/styles/plain.module.css";
import r from "./ReportPage.module.css";

export default function PayloadTopicPage() {
  const params = useParams();
  const [searchParams] = useSearchParams();
  const sourceFilter = searchParams.get("source") || "";
  const rawTopic = params["*"] || params.topic || "";
  let topicName = rawTopic;
  try {
    topicName = decodeURIComponent(rawTopic);
  } catch {
    topicName = rawTopic;
  }
  const [classId, setClassId] = useState<string | null>(null);
  const [sources, setSources] = useState<string[]>([]);
  const [rows, setRows] = useState<PayloadPassage[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    getPayloadTopic(topicName, sourceFilter || undefined, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setClassId(res.class_id);
        setSources(res.sources);
        setRows(res.rows);
      })
      .catch((err) => {
        if (!ctrl.signal.aborted && (err as Error)?.name !== "AbortError") setRows([]);
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [topicName, sourceFilter]);

  return (
    <Sheet here="payloads" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> /{" "}
        <Link to={sourceFilter ? `/payloads?source=${encodeURIComponent(sourceFilter)}` : "/payloads"}>
          Knowledge &amp; Payloads
        </Link>{" "}
        {sourceFilter && (
          <>
            / <Link to={`/payloads?source=${encodeURIComponent(sourceFilter)}`}>{sourceFilter}</Link>{" "}
          </>
        )}
        / {topicName}
      </p>
      <h1>{topicName}</h1>
      <p className={p.lede}>
        {rows.length} locally indexed passages of techniques, detection rules, mitigations, and
        payloads.
      </p>

      {sources.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 16 }}>
          {sources.map((src) => (
            <Link
              key={src}
              to={`/payloads?source=${encodeURIComponent(src)}`}
              className={p.badge}
              data-tone="local"
              style={{ textDecoration: "none" }}
            >
              {src}
            </Link>
          ))}
        </div>
      )}

      <div className={p.acts}>
        {classId && (
          <Link className={p.primary} to={classPath(classId)}>
            View Disclosed {classId} Reports
          </Link>
        )}
        <Link
          className={p.signal}
          to={`/analyst?prompt=${encodeURIComponent(`Combine ${topicName} techniques and payloads with real disclosed HackerOne bypasses to build a concrete test and mitigation plan.`)}`}
        >
          Analyze in Workbench →
        </Link>
        <Link to={sourceFilter ? `/payloads?source=${encodeURIComponent(sourceFilter)}` : "/payloads"}>
          All Topics
        </Link>
      </div>

      {loading ? (
        <SkeletonLines lines={5} />
      ) : rows.length === 0 ? (
        <div className={p.emptyState}>No passages found for &ldquo;{topicName}&rdquo;.</div>
      ) : (
        rows.map((t, i) => (
          <details key={t.id} className={p.fold} open={i < 2}>
            <summary>
              <span>{t.path}</span>
              {t.source && (
                <span className={p.badge} style={{ marginLeft: "auto" }}>
                  {t.source}
                </span>
              )}
            </summary>
            <div className={r.body} style={{ paddingBottom: 12 }}>
              <Writeup>{t.text}</Writeup>
            </div>
            {t.url && (
              <p className={p.small}>
                <a href={t.url} target="_blank" rel="noopener noreferrer">
                  Upstream source ↗
                </a>
              </p>
            )}
          </details>
        ))
      )}

      <p className={p.small}>
        100% locally indexed security reference corpus. Test only within authorized scope.
      </p>
    </Sheet>
  );
}
