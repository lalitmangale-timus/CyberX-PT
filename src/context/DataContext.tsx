import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { fetchAppData, type AppData } from '../api/client';

interface DataContextValue extends AppData {
  loading: boolean;
  offline: boolean;
  reload: () => void;
}

const EMPTY: AppData = { assets: [], findings: [], scansCompleted: 0, remediated: 0 };

const DataContext = createContext<DataContextValue | null>(null);

export function DataProvider({ children }: { children: ReactNode }) {
  const [data, setData] = useState<AppData>(EMPTY);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);

  const reload = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    try {
      const d = await fetchAppData(signal);
      setData(d);
      setOffline(false);
    } catch (err) {
      if ((err as Error).name === 'AbortError' || signal?.aborted) return;
      setData(EMPTY); // dev phase: empty is the correct, honest state
      setOffline(true);
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    reload(ctrl.signal);
    return () => ctrl.abort();
  }, [reload]);

  return (
    <DataContext.Provider value={{ ...data, loading, offline, reload: () => reload() }}>
      {children}
    </DataContext.Provider>
  );
}

export function useData() {
  const ctx = useContext(DataContext);
  if (!ctx) throw new Error('useData must be used inside DataProvider');
  return ctx;
}
