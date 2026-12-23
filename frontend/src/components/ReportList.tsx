import { Link } from "react-router-dom";
import { Sev } from "./Bars";
import { money, programPath } from "@/lib/format";
import { STATUSES, statusLabel } from "@/lib/taxonomy";
import type { ReportListItem } from "@/lib/types";
import s from "@/styles/plain.module.css";

export default function ReportList({
  rows,
  showProgram = true,
}: {
  rows: ReportListItem[];
  showProgram?: boolean;
}) {
  return (
    <ol className={s.reports}>
      {rows.map((r) => {
        const prog = r.program_name || r.program;
        const weak = r.weakness || r.weakness_guess;
        return (
          <li key={r.id}>
            <Sev level={r.severity} />
            <div>
              <Link to={`/report/${r.id}`}>{r.title}</Link>
              <small>
                {r.substate && r.substate !== "resolved" && (
                  <b className={s.flag}>{statusLabel(r.substate)}</b>
                )}
                {[
                  `#${r.id}`,
                  weak,
                  r.severity && r.severity !== "none" ? r.severity : null,
                  r.cvss_score ? `CVSS ${r.cvss_score}` : null,
                ]
                  .filter(Boolean)
                  .join(" · ")}
                {showProgram && prog ? (
                  <>
                    {" · "}
                    <Link to={programPath(prog)}>{prog}</Link>
                  </>
                ) : null}
              </small>
            </div>
            <span className={s.num}>{money(r.bounty)}</span>
            <span className={s.num}>
              {r.votes ? (
                <>
                  {r.votes.toLocaleString("en-US")} <i>votes</i>
                </>
              ) : null}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

export function StatusFilter({
  current,
  onChange,
}: {
  current: string;
  onChange: (status: string) => void;
}) {
  return (
    <div className={s.pick} role="group" aria-label="Filter by report status">
      {([["", "All"], ...STATUSES.slice(0, 4)] as [string, string][]).map(([k, label]) => (
        <button
          key={k}
          type="button"
          aria-pressed={k === current}
          onClick={() => onChange(k)}
        >
          {label}
        </button>
      ))}
    </div>
  );
}
