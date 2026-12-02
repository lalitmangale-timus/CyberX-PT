import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import * as api from '../api/assessments';
import type { Assessment, AssessmentMeta, AssessmentSummary } from '../api/assessments';

const SELECTED_KEY = 'cyberxpt-pt-selected';

const DEFAULT_META: AssessmentMeta = {
  SEVERITIES: ['Critical', 'High', 'Medium', 'Low', 'Info'],
  ASSESS_STATUS: ['Draft', 'In review', 'Complete'],
  FINDING_STATUS: ['Open', 'In review', 'Fixed', 'Accepted risk', 'False positive'],
  RETEST_RESULT: ['Fixed', 'Still Open'],
};

interface Ctx {
  list: AssessmentSummary[];
  meta: AssessmentMeta;
  selectedId: string | null;
  current: Assessment | null;
  loading: boolean;
  offline: boolean;
  select: (id: string) => void;
  reloadList: () => Promise<void>;
  reloadCurrent: () => Promise<void>;
  create: typeof api.createAssessment;
  patch: (patch: Parameters<typeof api.patchAssessment>[1]) => Promise<void>;
  remove: () => Promise<void>;
  addFinding: (input: Parameters<typeof api.addFinding>[1]) => Promise<void>;
  patchFinding: (fid: string, patch: Parameters<typeof api.patchFinding>[2]) => Promise<void>;
  deleteFinding: (fid: string) => Promise<void>;
  addEvidence: (input: Parameters<typeof api.addEvidence>[1]) => Promise<void>;
  deleteEvidence: (eid: string) => Promise<void>;
  addRetest: (input: Parameters<typeof api.addRetest>[1]) => Promise<void>;
}

const AssessmentContext = createContext<Ctx | null>(null);

export function AssessmentProvider({ children }: { children: ReactNode }) {
  const [list, setList] = useState<AssessmentSummary[]>([]);
  const [meta, setMeta] = useState<AssessmentMeta>(DEFAULT_META);
  const [selectedId, setSelectedId] = useState<string | null>(() => {
    try { return localStorage.getItem(SELECTED_KEY); } catch { return null; }
  });
  const [current, setCurrent] = useState<Assessment | null>(null);
  const [loading, setLoading] = useState(true);
  const [offline, setOffline] = useState(false);
  const selectedRef = useRef(selectedId);
  selectedRef.current = selectedId;

  const reloadList = useCallback(async () => {
    try {
      const { assessments, meta: m } = await api.listAssessments();
      setList(assessments);
      if (m) setMeta(m);
      setOffline(false);
      // Keep a valid selection: fall back to the first assessment if the stored
      // id no longer exists (deleted, or a fresh machine).
      setSelectedId((cur) => {
        if (cur && assessments.some((a) => a.id === cur)) return cur;
        return assessments[0]?.id ?? null;
      });
    } catch {
      setOffline(true);
    }
  }, []);

  const reloadCurrent = useCallback(async () => {
    const id = selectedRef.current;
    if (!id) { setCurrent(null); return; }
    try {
      setCurrent(await api.getAssessment(id));
      setOffline(false);
    } catch {
      setCurrent(null);
    }
  }, []);

  useEffect(() => {
    (async () => { setLoading(true); await reloadList(); setLoading(false); })();
  }, [reloadList]);

  useEffect(() => {
    try { selectedId ? localStorage.setItem(SELECTED_KEY, selectedId) : localStorage.removeItem(SELECTED_KEY); } catch { /* ignore */ }
    reloadCurrent();
  }, [selectedId, reloadCurrent]);

  const select = useCallback((id: string) => setSelectedId(id), []);

  // After any mutation, refresh both the current record and the list (counts).
  const afterChange = useCallback(async () => {
    await Promise.all([reloadCurrent(), reloadList()]);
  }, [reloadCurrent, reloadList]);

  const create: typeof api.createAssessment = useCallback(async (input) => {
    const a = await api.createAssessment(input);
    setSelectedId(a.id);
    await reloadList();
    setCurrent(a);
    return a;
  }, [reloadList]);

  const withId = <T,>(fn: (id: string) => Promise<T>) => async () => {
    const id = selectedRef.current;
    if (!id) throw new Error('No assessment selected.');
    return fn(id);
  };

  const patch = useCallback(async (p: Parameters<typeof api.patchAssessment>[1]) => {
    await withId((id) => api.patchAssessment(id, p))(); await afterChange();
  }, [afterChange]);
  const remove = useCallback(async () => {
    await withId((id) => api.deleteAssessment(id))();
    setSelectedId(null); setCurrent(null); await reloadList();
  }, [reloadList]);
  const addFinding = useCallback(async (input: Parameters<typeof api.addFinding>[1]) => {
    await withId((id) => api.addFinding(id, input))(); await afterChange();
  }, [afterChange]);
  const patchFinding = useCallback(async (fid: string, p: Parameters<typeof api.patchFinding>[2]) => {
    await withId((id) => api.patchFinding(id, fid, p))(); await afterChange();
  }, [afterChange]);
  const deleteFinding = useCallback(async (fid: string) => {
    await withId((id) => api.deleteFinding(id, fid))(); await afterChange();
  }, [afterChange]);
  const addEvidence = useCallback(async (input: Parameters<typeof api.addEvidence>[1]) => {
    await withId((id) => api.addEvidence(id, input))(); await afterChange();
  }, [afterChange]);
  const deleteEvidence = useCallback(async (eid: string) => {
    await withId((id) => api.deleteEvidence(id, eid))(); await afterChange();
  }, [afterChange]);
  const addRetest = useCallback(async (input: Parameters<typeof api.addRetest>[1]) => {
    await withId((id) => api.addRetest(id, input))(); await afterChange();
  }, [afterChange]);

  return (
    <AssessmentContext.Provider value={{
      list, meta, selectedId, current, loading, offline,
      select, reloadList, reloadCurrent, create, patch, remove,
      addFinding, patchFinding, deleteFinding, addEvidence, deleteEvidence, addRetest,
    }}>
      {children}
    </AssessmentContext.Provider>
  );
}

export function useAssessments() {
  const ctx = useContext(AssessmentContext);
  if (!ctx) throw new Error('useAssessments must be used inside AssessmentProvider');
  return ctx;
}
