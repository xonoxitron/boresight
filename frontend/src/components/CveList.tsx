import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { num } from "@/lib/format";
import s from "@/pages/AtlasPage.module.css";

type Row = [id: string, name: string, tone: number, zero: number, likely: number, blank: string];

export default function CveList({
  year,
  month,
  band,
}: {
  year: number;
  month: number;
  band: number;
}) {
  const [typed, setTyped] = useState("");
  const [q, setQ] = useState("");
  const [list, setList] = useState<{ key: string; total: number; rows: Row[] } | null>(null);
  const key = `year=${year}&month=${month}&band=${band}&q=${encodeURIComponent(q)}`;

  useEffect(() => {
    const t = setTimeout(() => setQ(typed.trim()), 220);
    return () => clearTimeout(t);
  }, [typed]);

  useEffect(() => {
    let live = true;
    fetch(`/api/cve-band?${key}`)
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
    fetch(`/api/cve-band?${key}&offset=${list.rows.length}`)
      .then((r) => r.json())
      .then((j) =>
        setList((p) =>
          p && p.key === key && Array.isArray(j.rows) ? { ...p, rows: [...p.rows, ...j.rows] } : p,
        ),
      )
      .catch(() => {});
  };

  const ready = list?.key === key;
  return (
    <>
      <input
        className={s.filter}
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
        placeholder="Filter by product, name or CVE ID"
        aria-label="Filter these CVEs"
        maxLength={80}
        spellCheck={false}
      />
      {!ready ? (
        <p className={s.note}>Loading…</p>
      ) : (
        <>
          {q && <p className={s.note}>{num(list.total)} match</p>}
          {list.rows.map((r) => (
            <Link key={r[0]} className={s.report} to={`/cve/${r[0]}`}>
              <span>{r[1] || r[0]}</span>
              <small>
                {r[1] ? `${r[0]} · ` : ""}
                {r[4]}% EPSS
              </small>
            </Link>
          ))}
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
