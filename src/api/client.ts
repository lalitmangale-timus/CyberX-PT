export type ToolStatus = 'found' | 'missing';
export type InputType = 'host' | 'url' | 'term' | 'path' | 'none';

export interface Tool {
  id: string;
  bin: string;
  desc: string;
  install: string;
  inputType: InputType;
  inputLabel: string;
  placeholder: string;
  status: ToolStatus;
  path: string | null;
}

export interface Integration { id: string; label: string; env: string; configured: boolean; }
export interface NextStep { text: string; cmd: string | null; }

export interface HostInfo {
  platform: string;
  arch: string;
  nodeVersion: string;
  cpus: number;
  memTotalMB: number;
  memFreeMB: number;
  uptimeSec: number;
}

export interface HealthResponse {
  ok: boolean;
  app: { name: string; version: string; runtime: string };
  host: HostInfo;
  available: number;
  total: number;
  tools: Tool[];
  installAll: string;
  nextSteps: NextStep[];
  localAi: { reachable: boolean; url: string; models: string[] };
  browser: { available: boolean; label: string | null };
  integrations: Integration[];
}

export interface ScanEvent {
  type: 'line' | 'done';
  tone?: 'info' | 'ok' | 'warn';
  text?: string;
  status?: string;
  exitCode?: number | null;
}

async function asError(res: Response): Promise<string> {
  try {
    const body = await res.json();
    return body.error || `Request failed (${res.status})`;
  } catch {
    return `Request failed (${res.status})`;
  }
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  const res = await fetch('/api/health', { signal });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function startScan(tool: string, target: string, authorized: boolean): Promise<{ id: string }> {
  const res = await fetch('/api/scan/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tool, target, authorized }),
  });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function stopScan(id: string): Promise<void> {
  await fetch(`/api/scan/${id}/stop`, { method: 'POST' });
}

/** Kicks off a tool's fixed install command on the backend. Returns the run id to stream. */
export async function installTool(id: string): Promise<{ id: string }> {
  const res = await fetch(`/api/tools/${id}/install`, { method: 'POST' });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

// ---------------------------------------------------------------- app data
import type { Asset, Finding } from '../data/types';

export interface AppData {
  assets: Asset[];
  findings: Finding[];
  scansCompleted: number;
  remediated: number;
}

export async function fetchAppData(signal?: AbortSignal): Promise<AppData> {
  const res = await fetch('/api/data', { signal });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export interface NewFinding {
  title: string;
  severity: Finding['severity'];
  kind: Finding['kind'];
  asset: string;
  detail: string;
  fix: string;
}

export async function postFindings(findings: NewFinding[], incrementScan = true): Promise<{ added: number }> {
  const res = await fetch('/api/findings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ findings, incrementScan }),
  });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

// ---------------------------------------------------------------- settings
export interface SettingsView {
  llm: {
    provider: string;
    ollamaHost: string;
    model: string;
    openai: { set: boolean };
    anthropic: { set: boolean };
  };
  admin: { passwordSet: boolean };
}

export interface ModelsView { ollama: string[]; openai: string[]; claude: string[]; defaults: Record<string, string>; }

export interface SettingsPatch {
  llm?: {
    provider?: string;
    ollamaHost?: string;
    model?: string;
    openaiKey?: string;
    anthropicKey?: string;
    clearOpenai?: boolean;
    clearAnthropic?: boolean;
  };
}

export async function fetchSettings(signal?: AbortSignal): Promise<SettingsView> {
  const res = await fetch('/api/settings', { signal });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function saveSettings(patch: SettingsPatch): Promise<SettingsView> {
  const res = await fetch('/api/settings', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(patch),
  });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function fetchModels(signal?: AbortSignal): Promise<ModelsView> {
  const res = await fetch('/api/settings/models', { signal });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function changePassword(current: string, next: string): Promise<void> {
  const res = await fetch('/api/settings/password', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current, next }),
  });
  if (!res.ok) throw new Error(await asError(res));
}

/** Opens an SSE stream for a scan. Returns the EventSource so the caller can close it. */
export function streamScan(id: string, onEvent: (e: ScanEvent) => void, onError: () => void): EventSource {
  const es = new EventSource(`/api/scan/${id}/stream`);
  es.onmessage = (msg) => {
    try {
      onEvent(JSON.parse(msg.data) as ScanEvent);
    } catch {
      /* ignore malformed frame */
    }
  };
  es.onerror = () => onError();
  return es;
}
