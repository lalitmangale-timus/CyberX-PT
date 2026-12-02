import { createContext, useContext, useRef, useState, type ReactNode } from 'react';
import { fetchHealth, startScan, stopScan, streamScan, postFindings, type ScanEvent, type NewFinding } from '../api/client';
import { useUi } from './UiContext';
import { useData } from './DataContext';

// App-level workflow engine. Lives at the app root so an in-progress assessment
// keeps running and streaming even when the user navigates to another page — the
// PtRunner page is just a view over this state. Runs the real tools in sequence
// (nmap → nuclei → ffuf), parses each tool's output into findings, and persists
// them server-side so they appear on the Findings page.

export type WorkflowStatus = 'idle' | 'running' | 'done' | 'stopped';
export type StepStatus = 'pending' | 'running' | 'complete' | 'error' | 'stopped' | 'skipped';
export interface LogLine { id: number; tone: string; text: string; }
export interface StepState { tool: string; label: string; status: StepStatus; lines: LogLine[]; exitCode: number | null; note: string | null; findings: number; }

interface StepDef { tool: string; label: string; kind: 'host' | 'url'; }
const PIPELINE: StepDef[] = [
  { tool: 'nmap', label: 'Port & service scan', kind: 'host' },
  { tool: 'nuclei', label: 'Template vulnerability checks', kind: 'url' },
  { tool: 'ffuf', label: 'Content / directory fuzzing', kind: 'url' },
];

interface WorkflowValue {
  status: WorkflowStatus;
  steps: StepState[];
  current: number;
  activeUrl: string;
  findingsAdded: number;
  start: (url: string) => Promise<void>;
  stop: () => Promise<void>;
}

const WorkflowContext = createContext<WorkflowValue | null>(null);
const blankSteps = (): StepState[] => PIPELINE.map((p) => ({ tool: p.tool, label: p.label, status: 'pending', lines: [], exitCode: null, note: null, findings: 0 }));

function parseUrl(input: string): URL | null {
  const s = input.trim();
  if (!s) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(s) ? s : `https://${s}`);
    return (u.protocol === 'http:' || u.protocol === 'https:') && u.hostname ? u : null;
  } catch { return null; }
}

const SEV = (s: string): NewFinding['severity'] =>
  (({ critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Low' }) as const)[s.toLowerCase() as 'low'] ?? 'Low';

// ── per-tool output → findings (heuristic, tolerant) ───────────────────────
function parseFindings(tool: string, lines: LogLine[], host: string): NewFinding[] {
  const text = lines.filter((l) => l.tone === 'info' && !l.text.startsWith('$ ')).map((l) => l.text);
  const out: NewFinding[] = [];
  if (tool === 'nmap') {
    for (const l of text) {
      const m = /^(\d+)\/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/.exec(l.trim());
      if (m) out.push({
        title: `Open ${m[2]} port ${m[1]} (${m[3]})`, severity: 'Low', kind: 'DAST', asset: host,
        detail: `nmap: ${l.trim()}`, fix: `Confirm ${m[3]} on port ${m[1]} should be exposed; firewall or disable if not required.`,
      });
    }
  } else if (tool === 'nuclei') {
    for (const l of text) {
      const m = /\[([^\]]+)\]\s*\[[^\]]+\]\s*\[(info|low|medium|high|critical)\]\s*(\S+)/i.exec(l);
      if (m) out.push({
        title: `nuclei: ${m[1]}`, severity: SEV(m[2]), kind: 'DAST', asset: host,
        detail: l.trim(), fix: 'Review the matched nuclei template and remediate the underlying issue.',
      });
    }
  } else if (tool === 'ffuf') {
    for (const l of text) {
      const t = l.trim();
      if (!t || /\s/.test(t)) continue; // -s prints a bare path/word per line
      if (/^https?:\/\//i.test(t) || /^\/?[\w\-./%~]+$/.test(t)) out.push({
        title: `Discovered path: ${t}`, severity: 'Low', kind: 'DAST', asset: host,
        detail: `ffuf matched: ${t}`, fix: 'Verify this path should be public; remove or protect it if sensitive.',
      });
      if (out.length >= 50) break; // ffuf can be noisy — cap it
    }
  }
  return out;
}

export function WorkflowProvider({ children }: { children: ReactNode }) {
  const { notify } = useUi();
  const { reload } = useData();

  const [status, setStatus] = useState<WorkflowStatus>('idle');
  const [steps, setSteps] = useState<StepState[]>(blankSteps());
  const [current, setCurrent] = useState(-1);
  const [activeUrl, setActiveUrl] = useState('');
  const [findingsAdded, setFindingsAdded] = useState(0);

  const esRef = useRef<EventSource | null>(null);
  const runIdRef = useRef<string | null>(null);
  const cancelledRef = useRef(false);
  const lineId = useRef(0);
  const findingsRef = useRef<NewFinding[]>([]);

  const patch = (i: number, p: Partial<StepState>) =>
    setSteps((prev) => prev.map((s, idx) => (idx === i ? { ...s, ...p } : s)));
  const pushLine = (i: number, tone: string, text: string) =>
    setSteps((prev) => prev.map((s, idx) => (idx === i ? { ...s, lines: [...s.lines.slice(-500), { id: ++lineId.current, tone, text }] } : s)));

  const runStep = (i: number, target: string, collect: LogLine[]): Promise<void> =>
    new Promise((resolve) => {
      patch(i, { status: 'running' });
      startScan(PIPELINE[i].tool, target, true)
        .then(({ id }) => {
          runIdRef.current = id;
          const onEvent = (e: ScanEvent) => {
            if (e.type === 'line') {
              collect.push({ id: ++lineId.current, tone: e.tone || 'info', text: e.text || '' });
              pushLine(i, e.tone || 'info', e.text || '');
            } else if (e.type === 'done') {
              esRef.current?.close();
              const st: StepStatus = e.status === 'complete' ? 'complete' : e.status === 'stopped' ? 'stopped' : 'error';
              patch(i, { status: st, exitCode: e.exitCode ?? null });
              resolve();
            }
          };
          esRef.current = streamScan(id, onEvent, () => { esRef.current?.close(); });
        })
        .catch((err) => {
          pushLine(i, 'warn', `Error: ${(err as Error).message}`);
          patch(i, { status: 'error', note: (err as Error).message });
          resolve();
        });
    });

  const start = async (url: string) => {
    const u = parseUrl(url);
    if (!u) { notify('Enter a valid http(s) URL'); return; }
    if (status === 'running') { notify('A workflow is already running'); return; }

    // Which tools are installed?
    let found = new Set<string>();
    try {
      const h = await fetchHealth();
      found = new Set(h.tools.filter((t) => t.status === 'found').map((t) => t.id));
    } catch {
      notify('Backend offline — cannot start workflow'); return;
    }

    cancelledRef.current = false;
    runIdRef.current = null;
    lineId.current = 0;
    findingsRef.current = [];
    setActiveUrl(u.toString());
    setFindingsAdded(0);
    setSteps(blankSteps());
    setStatus('running');

    for (let i = 0; i < PIPELINE.length; i++) {
      if (cancelledRef.current) { patch(i, { status: 'stopped' }); continue; }
      const def = PIPELINE[i];
      if (!found.has(def.tool)) {
        patch(i, { status: 'skipped', note: `${def.tool} is not installed — install it from System Health.` });
        continue;
      }
      setCurrent(i);
      const collect: LogLine[] = [];
      const target = def.kind === 'host' ? u.hostname : u.toString();
      await runStep(i, target, collect);

      // Parse this step's output into findings.
      const parsed = parseFindings(def.tool, collect, u.hostname);
      if (parsed.length) { findingsRef.current.push(...parsed); patch(i, { findings: parsed.length }); }

      if (cancelledRef.current) { for (let j = i + 1; j < PIPELINE.length; j++) patch(j, { status: 'stopped' }); break; }
    }

    setCurrent(-1);
    const stopped = cancelledRef.current;
    setStatus(stopped ? 'stopped' : 'done');

    // Persist findings and refresh app data so the Findings page shows them.
    const all = findingsRef.current;
    if (all.length) {
      try {
        await postFindings(all, true);
        setFindingsAdded(all.length);
        reload();
        notify(`${stopped ? 'Workflow stopped' : 'Workflow complete'} · ${all.length} findings saved`);
      } catch {
        notify('Workflow finished but findings could not be saved');
      }
    } else {
      notify(stopped ? 'Workflow stopped' : 'Workflow complete · no findings parsed');
    }
  };

  const stop = async () => {
    cancelledRef.current = true;
    if (runIdRef.current) { try { await stopScan(runIdRef.current); } catch { /* already gone */ } }
    notify('Stopping…');
  };

  return (
    <WorkflowContext.Provider value={{ status, steps, current, activeUrl, findingsAdded, start, stop }}>
      {children}
    </WorkflowContext.Provider>
  );
}

export function useWorkflow() {
  const ctx = useContext(WorkflowContext);
  if (!ctx) throw new Error('useWorkflow must be used inside WorkflowProvider');
  return ctx;
}
