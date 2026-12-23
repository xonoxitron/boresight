import { useState } from "react";
import { shortHash } from "@/lib/format";
import type { ReceiptRecord } from "@/lib/types";
import s from "./ReceiptChip.module.css";

/** Compact expandable cryptographic HMAC-SHA256 tool-execution receipt badge. */
export default function ReceiptChip({ receipt }: { receipt: ReceiptRecord }) {
  const [open, setOpen] = useState(false);
  const isErr = Boolean(receipt.is_error);

  return (
    <span className={s.wrap}>
      <button
        type="button"
        className={s.chip}
        data-error={isErr ? "" : undefined}
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        title="Inspect HMAC-SHA256 deterministic local tool receipt"
      >
        <span className={s.dot} />
        HMAC {isErr ? "ERR" : "✓"} {shortHash(receipt.receipt_hmac, 6, 4)}
        {typeof receipt.duration_ms === "number" ? ` · ${receipt.duration_ms}ms` : ""}
      </button>
      {open && (
        <dl className={s.detail}>
          <dt>receipt_id</dt>
          <dd>{receipt.receipt_id}</dd>
          <dt>tool</dt>
          <dd>{receipt.tool_name}</dd>
          {receipt.caller && (
            <>
              <dt>caller</dt>
              <dd>{receipt.caller}</dd>
            </>
          )}
          <dt>hmac_alg</dt>
          <dd>{receipt.hmac_alg || "hmac-sha256"}</dd>
          <dt>receipt_hmac</dt>
          <dd>{receipt.receipt_hmac}</dd>
          {receipt.prev_receipt_hmac && (
            <>
              <dt>prev_hmac</dt>
              <dd>{receipt.prev_receipt_hmac}</dd>
            </>
          )}
          {receipt.args_sha256 && (
            <>
              <dt>args_sha256</dt>
              <dd>{receipt.args_sha256}</dd>
            </>
          )}
          {receipt.result_sha256 && (
            <>
              <dt>result_sha256</dt>
              <dd>{receipt.result_sha256}</dd>
            </>
          )}
        </dl>
      )}
    </span>
  );
}
