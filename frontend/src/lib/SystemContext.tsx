import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { clearApiToken, getApiToken, getSystemHealth, invalidateClientCache, onAuthRequired } from "./api";
import type { SystemHealth } from "./types";
import TokenModal from "@/components/TokenModal";

type SystemCtxValue = {
  health: SystemHealth | null;
  error: string | null;
  readonly: boolean;
  hasToken: boolean;
  authVersion: number;
  refresh: () => void;
  syncHealth: (next: SystemHealth) => void;
  openTokenModal: (reason?: string) => void;
};

const SystemContext = createContext<SystemCtxValue>({
  health: null,
  error: null,
  readonly: false,
  hasToken: false,
  authVersion: 0,
  refresh: () => {},
  syncHealth: () => {},
  openTokenModal: () => {},
});

export function SystemProvider({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tokenModalOpen, setTokenModalOpen] = useState(false);
  const [tokenReason, setTokenReason] = useState<string | null>(null);
  const [hasToken, setHasToken] = useState(() => Boolean(getApiToken()));
  const [authVersion, setAuthVersion] = useState(0);

  const syncHealth = useCallback((next: SystemHealth) => {
    setHealth(next);
    setError(null);
  }, []);

  const refresh = useCallback(() => {
    getSystemHealth()
      .then((h) => {
        setHealth(h);
        setError(null);
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "Backend offline");
      });
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    return onAuthRequired((reason) => {
      setTokenReason(reason);
      setTokenModalOpen(true);
    });
  }, []);

  const openTokenModal = useCallback((reason?: string) => {
    setTokenReason(reason ?? null);
    setTokenModalOpen(true);
  }, []);

  const handleUnlock = useCallback(() => {
    setHasToken(Boolean(getApiToken()));
    setTokenModalOpen(false);
    setTokenReason(null);
    invalidateClientCache();
    setAuthVersion((v) => v + 1);
    refresh();
  }, [refresh]);

  const handleClearToken = useCallback(() => {
    clearApiToken();
    invalidateClientCache();
    setHasToken(false);
  }, []);

  const readonly = Boolean(health?.database?.readonly);

  return (
    <SystemContext.Provider
      value={{ health, error, readonly, hasToken, authVersion, refresh, syncHealth, openTokenModal }}
    >
      {children}
      {tokenModalOpen && (
        <TokenModal
          reason={tokenReason}
          onUnlock={handleUnlock}
          onClear={handleClearToken}
          onClose={() => setTokenModalOpen(false)}
        />
      )}
    </SystemContext.Provider>
  );
}

export function useSystemHealth() {
  return useContext(SystemContext);
}
