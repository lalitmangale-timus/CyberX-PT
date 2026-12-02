// Client for the website configuration scanner (server/webscan.mjs).

export type CheckResult = 'pass' | 'warn' | 'fail' | 'info';

export interface ScanCheck {
  name: string;
  result: CheckResult;
  evidence: string;
}

export interface Redirect { from: string; to: string; status: number; }

export interface WebScan {
  id: string;
  url: string;
  finalUrl: string | null;
  status: number | null;
  ok: boolean;
  resolvedIp?: string | null;
  server?: string | null;
  redirects: Redirect[];
  checks: ScanCheck[];
  durationMs: number;
  startedAt: string;
  error: string | null;
}

export interface WebScanSummary {
  id: string;
  url: string;
  finalUrl: string | null;
  status: number | null;
  ok: boolean;
  error: string | null;
  startedAt: string;
  durationMs: number;
  summary: { pass: number; fail: number; warn: number } | null;
}

async function asError(res: Response): Promise<string> {
  try { return (await res.json()).error || `Request failed (${res.status})`; }
  catch { return `Request failed (${res.status})`; }
}

export async function runWebScan(url: string): Promise<WebScan> {
  const res = await fetch('/api/webscan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

export async function listWebScans(signal?: AbortSignal): Promise<WebScanSummary[]> {
  const res = await fetch('/api/webscans', { signal });
  if (!res.ok) throw new Error(await asError(res));
  return (await res.json()).scans;
}

export async function getWebScan(id: string, signal?: AbortSignal): Promise<WebScan> {
  const res = await fetch(`/api/webscans/${id}`, { signal });
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}
