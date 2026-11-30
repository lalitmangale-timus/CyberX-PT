// Builds the System Health payload. Every field here is REAL and verifiable on
// the host at request time — no placeholder counts, no fabricated modules.
// Anything optional that can't be detected reports as not-available.

import os from 'node:os';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ollamaHost } from './settings.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));

function appVersion() {
  try {
    return JSON.parse(readFileSync(path.join(here, '..', 'package.json'), 'utf8')).version || '1.0.0';
  } catch {
    return '1.0.0';
  }
}

/** Probe the configured Ollama server. Real check; never throws. */
async function probeOllama() {
  const url = ollamaHost();
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 700);
    const res = await fetch(`${url}/api/tags`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (!res.ok) return { reachable: false, url, models: [] };
    const data = await res.json();
    return { reachable: true, url, models: (data.models || []).map((m) => m.name).filter(Boolean) };
  } catch {
    return { reachable: false, url, models: [] };
  }
}

const BROWSER_PATHS = [
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
];

/** Detect a real Chromium-family browser usable for headless DAST. */
async function detectBrowser(locate) {
  for (const p of BROWSER_PATHS) if (existsSync(p)) return { available: true, label: path.basename(p) };
  for (const bin of ['chromium', 'chrome', 'google-chrome', 'msedge']) {
    if (await locate(bin)) return { available: true, label: bin };
  }
  return { available: false, label: null };
}

// Optional integrations: each is a REAL check of whether its credential is set
// in the backend environment. No fabricated totals — just configured or not.
const INTEGRATIONS = [
  { id: 'shodan', label: 'Shodan (recon enrichment)', env: 'SHODAN_API_KEY' },
  { id: 'nvd', label: 'NVD (CVE scoring)', env: 'NVD_API_KEY' },
  { id: 'slack', label: 'Slack (alerting)', env: 'SLACK_WEBHOOK_URL' },
  { id: 'jira', label: 'Jira (ticketing)', env: 'JIRA_TOKEN' },
  { id: 'proxy', label: 'HTTP proxy (egress)', env: 'HTTPS_PROXY' },
];

export async function buildHealth(detectTools, locate) {
  const [tools, ollama, browser] = await Promise.all([detectTools(), probeOllama(), detectBrowser(locate)]);

  const available = tools.filter((t) => t.status === 'found').length;
  const missing = tools.filter((t) => t.status === 'missing');
  const installAll = missing.map((t) => t.install).join(' ; ');

  const integrations = INTEGRATIONS.map((c) => ({
    id: c.id, label: c.label, env: c.env, configured: !!process.env[c.env],
  }));

  const nextSteps = [];
  if (missing.length) nextSteps.push({ text: `Install missing scanners (${missing.map((t) => t.id).join(', ')})`, cmd: installAll });
  if (!ollama.reachable) nextSteps.push({ text: 'Start Ollama to enable the local AI (keyless, private)', cmd: 'ollama serve' });
  nextSteps.push({ text: 'Run an authorized assessment from the SAST / DAST pages', cmd: null });
  nextSteps.push({ text: 'Generate a deliverable report from the Report page', cmd: null });

  return {
    ok: true,
    app: { name: 'CyberX-PT', version: appVersion(), runtime: `Node ${process.version}` },
    host: {
      platform: process.platform,
      arch: process.arch,
      nodeVersion: process.version,
      cpus: os.cpus().length,
      memTotalMB: Math.round(os.totalmem() / 1048576),
      memFreeMB: Math.round(os.freemem() / 1048576),
      uptimeSec: Math.round(process.uptime()),
    },
    available,
    total: tools.length,
    tools,
    installAll,
    nextSteps,
    localAi: ollama,
    browser,
    integrations,
  };
}
