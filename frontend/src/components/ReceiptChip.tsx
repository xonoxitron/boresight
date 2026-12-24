import { useState } from "react";
import { copyText } from "@/lib/export";
import { shortHash } from "@/lib/format";
import type { ReceiptRecord } from "@/lib/types";
import s from "./ReceiptChip.module.css";

/** Compact expandable cryptographic HMAC-SHA256 tool-execution receipt badge. */
export default function ReceiptChip({ receipt }: { receipt: ReceiptRecord }) {
  const [open, setOpen] = useState(false);
  const [copiedKind, setCopiedKind] = useState<"hmac" | "json" | null>(null);
  const isErr = Boolean(receipt.is_error);

  const handleCopy = async (kind: "hmac" | "json") => {
    const payload =
      kind === "hmac" ? receipt.receipt_hmac : JSON.stringify(receipt, null, 2);
    const ok = await copyText(payload);
    if (ok) {
      setCopiedKind(kind);
      window.setTimeout(() => setCopiedKind(null), 1500);
    }
  };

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
        <div className={s.detailBox}>
          <div className={s.detailActions}>
            <button
              type="button"
              className={s.copyBtn}
              data-copied={copiedKind === "hmac" ? "" : undefined}
              onClick={() => handleCopy("hmac")}
            >
              {copiedKind === "hmac" ? "Copied HMAC" : "Copy HMAC"}
            </button>
            <button
              type="button"
              className={s.copyBtn}
              data-copied={copiedKind === "json" ? "" : undefined}
              onClick={() => handleCopy("json")}
            >
              {copiedKind === "json" ? "Copied JSON" : "Copy JSON"}
            </button>
          </div>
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
        </div>
      )}
    </span>
  );
}
