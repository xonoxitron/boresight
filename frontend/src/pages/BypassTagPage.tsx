import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import ReportList from "@/components/ReportList";
import { SkeletonRows } from "@/components/Skeleton";
import { getBypassTag } from "@/lib/api";
import { num } from "@/lib/format";
import type { ReportListItem } from "@/lib/types";
import p from "@/styles/plain.module.css";

export default function BypassTagPage() {
  const { tag } = useParams();
  const tagId = decodeURIComponent(tag || "");
  const [data, setData] = useState<{
    id: string;
    name: string;
    about: string;
    count: number;
    rows: ReportListItem[];
  } | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let live = true;
    setLoading(true);
    getBypassTag(tagId, 100)
      .then((res) => {
        if (live) setData(res);
      })
      .catch(() => {
        if (live) setData(null);
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [tagId]);

  return (
    <Sheet here="bypasses" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / <Link to="/bypasses">Bypasses</Link> / {data?.name || tagId}
      </p>
      <h1>Bypassing {data?.name || tagId}</h1>
      {data?.about && (
        <p className={p.lede}>
          {data.about}. {num(data.count)} disclosed reports matched in local corpus.
        </p>
      )}
      <div className={p.acts}>
        <Link
          className={p.signal}
          to={`/analyst?prompt=${encodeURIComponent(`Extract concrete payloads and techniques for bypassing ${data?.name || tagId} from disclosed reports and PayloadsAllTheThings.`)}`}
        >
          Synthesize {data?.name || tagId} Bypass Playbook in Workbench →
        </Link>
        <Link to="/bypasses">All 18 Defenses</Link>
      </div>

      {loading ? (
        <SkeletonRows rows={6} />
      ) : !data || data.rows.length === 0 ? (
        <div className={p.emptyState}>No reports tagged under "{tagId}" yet.</div>
      ) : (
        <ReportList rows={data.rows} />
      )}
    </Sheet>
  );
}
