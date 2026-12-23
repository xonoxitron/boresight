import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { getSystemHealth } from "./api";
import type { SystemHealth } from "./types";

type SystemCtxValue = {
  health: SystemHealth | null;
  error: string | null;
  refresh: () => void;
};

const SystemContext = createContext<SystemCtxValue>({
  health: null,
  error: null,
  refresh: () => {},
});

export function SystemProvider({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [error, setError] = useState<string | null>(null);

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

  return (
    <SystemContext.Provider value={{ health, error, refresh }}>
      {children}
    </SystemContext.Provider>
  );
}

export function useSystemHealth() {
  return useContext(SystemContext);
}
