import { useEffect, useRef, useState } from "react";
import {
  clearApiToken,
  getApiToken,
  hasSessionPersistedToken,
  invalidateClientCache,
  setApiToken,
  validateApiToken,
} from "@/lib/api";
import { useFocusTrap } from "@/lib/useFocusTrap";
import s from "./TokenModal.module.css";

export default function TokenModal({
  reason,
  onUnlock,
  onClear,
  onClose,
}: {
  reason?: string | null;
  onUnlock: () => void;
  onClear?: () => void;
  onClose: () => void;
}) {
  const [hasStored, setHasStored] = useState(() => Boolean(getApiToken()));
  const [token, setToken] = useState(() => getApiToken() || "");
  const [persistSession, setPersistSession] = useState(() => hasSessionPersistedToken());
  const [validating, setValidating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const boxRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  useFocusTrap(boxRef, true, onClose);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (validating) return;
    const cleaned = token.trim();
    if (!cleaned) {
      setError("Enter the local BORESIGHT_API_TOKEN value.");
      return;
    }
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setValidating(true);
    setError(null);
    const check = await validateApiToken(cleaned, ctrl.signal);
    if (ctrl.signal.aborted) return;
    setValidating(false);
    if (!check.ok) {
      setError(check.message);
      return;
    }
    setApiToken(cleaned, { persistSession });
    setHasStored(true);
    setError(null);
    onUnlock();
  };

  const handleClear = () => {
    abortRef.current?.abort();
    clearApiToken();
    invalidateClientCache();
    setHasStored(false);
    setToken("");
    setPersistSession(false);
    setError(null);
    onClear?.();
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
          <button type="button" className={s.close} onClick={onClose} aria-label="Esc: Close token modal">
            Esc
          </button>
        </header>

        <form className={s.body} onSubmit={handleSubmit}>
          <p className={s.desc}>
            This local server requires a bearer token configured via <code>BORESIGHT_API_TOKEN</code>{" "}
            or <code>BORESIGHT_API_TOKENS</code>. Your token stays strictly in browser memory (never
            sent outside this origin). Unlocking preserves unsaved drafts and active sessions.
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
              disabled={validating}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="Paste local BORESIGHT_API_TOKEN..."
            />
          </div>

          <label className={s.check}>
            <input
              type="checkbox"
              checked={persistSession}
              disabled={validating}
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
            <button type="submit" className={s.primary} disabled={validating}>
              {validating ? "Verifying Token..." : "Unlock Local Session"}
            </button>
            {hasStored && (
              <button type="button" className={s.ghost} disabled={validating} onClick={handleClear}>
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
