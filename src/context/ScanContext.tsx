import { createContext, useCallback, useContext, useEffect, useReducer, useRef, type ReactNode } from 'react';
import type { ScanKind } from '../data/types';
import { useUi } from './UiContext';

export type ScanMode = 'idle' | 'running' | 'paused' | 'complete' | 'stopped';
export type LogTone = 'info' | 'ok' | 'warn';

export interface LogLine {
  id: number;
  time: string;
  msg: string;
  tone: LogTone;
}

export interface ScanState {
  percent: number;
  mode: ScanMode;
  lastStage: number;
  elapsedMs: number;
  status: string;
  logs: LogLine[];
  /** Number of demo runs that reached 100% (persists across restarts). */
  completedRuns: number;
}

export const TICK_MS = 130;
export const phases: Record<ScanKind, string[]> = {
  sast: ['Scope', 'Source analysis', 'Correlate', 'Results'],
  dast: ['Preflight', 'Discover', 'Validate', 'Results'],
};
const demoMessages: Record<ScanKind, string[]> = {
  sast: ['Demo repository scope confirmed', 'Static rule catalog initialized', 'Source files being analyzed', 'Secrets pattern checks simulated', 'Dependency metadata reviewed', 'Code rule results correlated', 'Fictional evidence normalized', 'Demo assessment completed'],
  dast: ['Demo target scope confirmed', 'Safety preflight simulated', 'Service routes and endpoints mapped', 'HTTP response checks simulated', 'Authentication controls reviewed', 'Results correlated with target', 'Fictional evidence normalized', 'Demo assessment completed'],
};
const READY = 'Ready for a demo assessment.';
const MAX_LOGS = 12;

let logId = 0;
const line = (msg: string, tone: LogTone = 'info'): LogLine => ({
  id: ++logId,
  time: new Date().toLocaleTimeString('en-GB', { hour12: false }),
  msg,
  tone,
});
const withLogs = (logs: LogLine[], ...add: LogLine[]) => [...logs, ...add].slice(-MAX_LOGS);

const initial = (): ScanState => ({
  percent: 0, mode: 'idle', lastStage: -1, elapsedMs: 0, status: READY, completedRuns: 0,
  logs: [line('Ready. All activity is simulated.')],
});

type Action =
  | { type: 'start' | 'tick' | 'togglePause' | 'stop'; kind: ScanKind };

type State = Record<ScanKind, ScanState>;

function scanReducer(state: State, { type, kind }: Action): State {
  const s = state[kind];
  let next: ScanState = s;

  switch (type) {
    case 'start':
      next = {
        percent: 0, mode: 'running', lastStage: 0, elapsedMs: 0, completedRuns: s.completedRuns,
        status: `Simulating ${phases[kind][0].toLowerCase()}…`,
        logs: [line(`New ${kind.toUpperCase()} demonstration started`), line('This is an offline simulation; no real security tests run', 'warn')],
      };
      break;
    case 'tick': {
      if (s.mode !== 'running') return state;
      const percent = Math.min(100, s.percent + 2);
      const stage = Math.min(3, Math.floor(percent / 25));
      const add: LogLine[] = [];
      if (stage !== s.lastStage) add.push(line(`Stage ${stage + 1}: ${phases[kind][stage]}`));
      if (percent % 12 === 0) {
        const idx = Math.min(demoMessages[kind].length - 2, Math.floor(percent / 15));
        add.push(line(demoMessages[kind][idx], percent > 65 ? 'ok' : 'info'));
      }
      const done = percent >= 100;
      if (done) add.push(line('Demo completed; all findings are fictional', 'ok'));
      next = {
        ...s, percent, lastStage: stage, elapsedMs: s.elapsedMs + TICK_MS,
        mode: done ? 'complete' : 'running',
        completedRuns: s.completedRuns + (done ? 1 : 0),
        status: done ? 'Demo complete — select View sample findings to explore results.' : `${phases[kind][stage]} · ${percent}% complete (simulation)`,
        logs: withLogs(s.logs, ...add),
      };
      break;
    }
    case 'togglePause':
      if (s.mode === 'running') {
        next = { ...s, mode: 'paused', status: `Paused at ${s.percent}%. Resume when ready.`, logs: withLogs(s.logs, line('Demo paused by user', 'warn')) };
      } else if (s.mode === 'paused') {
        next = { ...s, mode: 'running', status: 'Resuming demonstration…', logs: withLogs(s.logs, line('Demo resumed')) };
      }
      break;
    case 'stop':
      if (s.mode === 'running' || s.mode === 'paused') {
        next = { ...s, mode: 'stopped', status: `Stopped at ${s.percent}%. Start again to reset.`, logs: withLogs(s.logs, line('Demo scan stopped by user', 'warn')) };
      } else {
        next = { ...initial(), completedRuns: s.completedRuns, logs: [line('Ready to start. No external tools connected.')] };
      }
      break;
  }
  return next === s ? state : { ...state, [kind]: next };
}

interface ScanContextValue {
  scans: State;
  start: (k: ScanKind) => void;
  togglePause: (k: ScanKind) => void;
  stop: (k: ScanKind) => void;
  completedCount: number;
}

const ScanContext = createContext<ScanContextValue | null>(null);

export function ScanProvider({ children }: { children: ReactNode }) {
  const { notify } = useUi();
  const [scans, dispatch] = useReducer(scanReducer, undefined, () => ({ sast: initial(), dast: initial() }));
  const prevModes = useRef<Record<ScanKind, ScanMode>>({ sast: 'idle', dast: 'idle' });

  const anyRunning = scans.sast.mode === 'running' || scans.dast.mode === 'running';
  useEffect(() => {
    if (!anyRunning) return;
    const id = window.setInterval(() => {
      dispatch({ type: 'tick', kind: 'sast' });
      dispatch({ type: 'tick', kind: 'dast' });
    }, TICK_MS);
    return () => window.clearInterval(id);
  }, [anyRunning]);

  // Side effects on mode transitions (toasts, completed counter).
  useEffect(() => {
    (['sast', 'dast'] as ScanKind[]).forEach((k) => {
      const prev = prevModes.current[k];
      const mode = scans[k].mode;
      if (prev !== mode) {
        if (mode === 'complete') notify(`${k.toUpperCase()} demo complete — no real scan performed`);
        if (mode === 'stopped') notify(`${k.toUpperCase()} demo stopped`);
        prevModes.current[k] = mode;
      }
    });
  }, [scans, notify]);

  const start = useCallback((kind: ScanKind) => dispatch({ type: 'start', kind }), []);
  const togglePause = useCallback((kind: ScanKind) => dispatch({ type: 'togglePause', kind }), []);
  const stop = useCallback((kind: ScanKind) => dispatch({ type: 'stop', kind }), []);

  return (
    <ScanContext.Provider value={{ scans, start, togglePause, stop, completedCount: scans.sast.completedRuns + scans.dast.completedRuns }}>
      {children}
    </ScanContext.Provider>
  );
}

export function useScans() {
  const ctx = useContext(ScanContext);
  if (!ctx) throw new Error('useScans must be used inside ScanProvider');
  return ctx;
}
