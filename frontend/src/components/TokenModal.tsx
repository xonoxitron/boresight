import { useRef, useState } from "react";
import { clearApiToken, getApiToken, setApiToken } from "@/lib/api";
import { useFocusTrap } from "@/lib/useFocusTrap";
import s from "./TokenModal.module.css";

export default function TokenModal({
  reason,
  onUnlock,
  onClose,
}: {
  reason?: string | null;
  onUnlock: () => void;
  onClose: () => void;
}) {
  const existing = getApiToken();
  const [token, setToken] = useState(existing || "");
  const [persistSession, setPersistSession] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const boxRef = useRef<HTMLDivElement>(null);

  useFocusTrap(boxRef, true, onClose);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = token.trim();
    if (!cleaned) {
      setError("Enter the local BORESIGHT_API_TOKEN value.");
      return;
    }
    setApiToken(cleaned, { persistSession });
    setError(null);
    onUnlock();
  };

  const handleClear = () => {
    clearApiToken();
    setToken("");
    setError(null);
  };

  return (
    <div
      className={s.backdrop}
      role="dialog"
      aria-modal="true"
      aria-labelledby="token-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={s.box} ref={boxRef} tabIndex={-1}>
        <header className={s.head}>
          <div>
            <p className={s.eyebrow}>LOCAL API AUTHENTICATION</p>
            <h2 id="token-modal-title">Unlock Boresight API Token</h2>
          </div>
          <button type="button" className={s.close} onClick={onClose} aria-label="Close token modal">
            Esc
          </button>
        </header>

        <form className={s.body} onSubmit={handleSubmit}>
          <p className={s.desc}>
            This local server requires a bearer token configured via <code>BORESIGHT_API_TOKEN</code>{" "}
            or <code>BORESIGHT_API_TOKENS</code>. Your token stays strictly in browser memory (never
            sent outside this origin).
          </p>

          {reason && (
            <div className={s.warn} role="alert">
              {reason}
            </div>
          )}

          <div className={s.field}>
            <label htmlFor="bs-api-token-input">Bearer Token</label>
            <input
              id="bs-api-token-input"
              data-autofocus=""
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste local BORESIGHT_API_TOKEN..."
            />
          </div>

          <label className={s.check}>
            <input
              type="checkbox"
              checked={persistSession}
              onChange={(e) => setPersistSession(e.target.checked)}
            />
            <span>Keep in this browser tab (sessionStorage) until tab closes</span>
          </label>

          {error && (
            <div className={s.warn} role="alert">
              {error}
            </div>
          )}

          <div className={s.actions}>
            <button type="submit" className={s.primary}>
              Unlock Local Session
            </button>
            {existing && (
              <button type="button" className={s.ghost} onClick={handleClear}>
                Clear Stored Token
              </button>
            )}
            <button type="button" className={s.ghost} onClick={onClose}>
              Cancel
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
