import { useEffect, useState } from "react";
import { copyText } from "@/lib/export";
import { num } from "@/lib/format";
import { SkeletonLines } from "./Skeleton";
import s from "@/pages/AtlasPage.module.css";

export default function HostList({ program, suffix }: { program: string; suffix: string }) {
  const [typed, setTyped] = useState("");
  const [q, setQ] = useState("");
  const [copied, setCopied] = useState(false);
  const [list, setList] = useState<{ key: string; total: number; rows: string[] } | null>(null);
  const key = `program=${encodeURIComponent(program)}&suffix=${encodeURIComponent(suffix)}&q=${encodeURIComponent(q)}`;

  useEffect(() => {
    const t = setTimeout(() => setQ(typed.trim()), 220);
    return () => clearTimeout(t);
  }, [typed]);

  useEffect(() => {
    let live = true;
    fetch(`/api/subdomains?${key}`)
      .then((r) => r.json())
      .then((j) => {
        if (live) setList({ key, total: Number(j.total ?? 0), rows: Array.isArray(j.rows) ? j.rows : [] });
      })
      .catch(() => {
        if (live) setList({ key, total: 0, rows: [] });
      });
    return () => {
      live = false;
    };
  }, [key]);

  const more = () => {
    if (!list) return;
    fetch(`/api/subdomains?${key}&offset=${list.rows.length}`)
      .then((r) => r.json())
      .then((j) =>
        setList((p) =>
          p && p.key === key && Array.isArray(j.rows) ? { ...p, rows: [...p.rows, ...j.rows] } : p,
        ),
      )
      .catch(() => {});
  };

  const ready = list?.key === key;

  const copyVisible = async () => {
    if (!ready || !list.rows.length) return;
    const ok = await copyText(list.rows.join("\n"));
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    }
  };

  return (
    <>
      <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap", marginBottom: "8px" }}>
        <input
          className={s.filter}
          style={{ marginBottom: 0, flex: "1 1 220px" }}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          placeholder="Filter: api, staging, admin, graphql"
          aria-label="Filter subdomains"
          maxLength={80}
          spellCheck={false}
        />
        {ready && list.rows.length > 0 && (
          <button
            type="button"
            className={s.more}
            style={{ marginTop: 0, whiteSpace: "nowrap" }}
            onClick={copyVisible}
          >
            {copied ? `Copied ${num(list.rows.length)} hosts` : `Copy visible (${num(list.rows.length)})`}
          </button>
        )}
      </div>
      {!ready ? (
        <SkeletonLines lines={4} compact />
      ) : (
        <>
          {q && <p className={s.note}>{num(list.total)} match</p>}
          <ol className={s.hosts}>
            {list.rows.map((h) => (
              <li key={h}>{h}</li>
            ))}
          </ol>
          {list.rows.length === 0 && <p className={s.note}>Nothing matches.</p>}
          {list.rows.length < list.total && (
            <button type="button" className={s.more} onClick={more}>
              Show more ({num(list.total - list.rows.length)} left)
            </button>
          )}
        </>
      )}
    </>
  );
}
