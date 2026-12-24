import s from "./Skeleton.module.css";

export function SkeletonLines({
  lines = 4,
  compact = false,
}: {
  lines?: number;
  compact?: boolean;
}) {
  const widths = [92, 76, 86, 64, 80, 52];
  return (
    <div
      className={compact ? `${s.stack} ${s.compact}` : s.stack}
      role="status"
      aria-label="Loading local data"
    >
      {Array.from({ length: lines }, (_, i) => (
        <span
          key={i}
          className={s.bar}
          style={{ width: `${widths[i % widths.length]}%` }}
        />
      ))}
    </div>
  );
}

export function SkeletonRows({ rows = 6 }: { rows?: number }) {
  return (
    <div className={s.rows} role="status" aria-label="Loading local records">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className={s.row}>
          <span className={s.cellMain} style={{ width: `${58 + (i % 3) * 14}%` }} />
          <span className={s.cellMeta} />
        </div>
      ))}
    </div>
  );
}
