// CyberX-PT backend — detects and runs external security tools for AUTHORIZED
// penetration testing. Every run requires an explicit authorized=true flag.
//
//   node server/index.mjs        (or: npm run server)

import express from 'express';
import cors from 'cors';
import { spawn, execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { TOOLS, toolById, validateTarget } from './tools.mjs';
import { buildHealth } from './health.mjs';
import { publicSettings, updateSettings, changePassword, ollamaHost, PROVIDER_MODELS, PROVIDER_DEFAULT } from './settings.mjs';
import { getData, resetData } from './store.mjs';

const PORT = process.env.PORT || 8787;
const SCAN_TIMEOUT_MS = Number(process.env.SCAN_TIMEOUT_MS) || 5 * 60 * 1000;
const MAX_LINES = 5000;
const MAX_CONCURRENT = 4;

const app = express();
app.use(cors());
app.use(express.json());

// ---------------------------------------------------------------- tool detection
const WHICH = process.platform === 'win32' ? 'where' : 'which';

// Some Windows installers (e.g. winget Insecure.Nmap) put tools in Program Files
// without adding them to PATH. Append known install dirs so detection and spawn find them.
if (process.platform === 'win32') {
  const extraDirs = [
    'C:\\Program Files (x86)\\Nmap',
    'C:\\Program Files\\Nmap',
  ].filter((d) => existsSync(d));
  const current = (process.env.PATH || '').split(';').map((p) => p.toLowerCase());
  const missing = extraDirs.filter((d) => !current.includes(d.toLowerCase()));
  if (missing.length) process.env.PATH = [process.env.PATH, ...missing].join(';');
}

function locate(bin) {
  return new Promise((resolve) => {
    execFile(WHICH, [bin], { windowsHide: true }, (err, stdout) => {
      if (err || !stdout.trim()) return resolve(null);
      resolve(stdout.split(/\r?\n/)[0].trim());
    });
  });
}

async function detectTools() {
  return Promise.all(
    TOOLS.map(async (t) => {
      const foundPath = await locate(t.bin);
      return {
        id: t.id,
        bin: t.bin,
        desc: t.desc,
        install: t.install,
        inputType: t.inputType,
        inputLabel: t.inputLabel,
        placeholder: t.placeholder,
        status: foundPath ? 'found' : 'missing',
        path: foundPath,
      };
    }),
  );
}

// ---------------------------------------------------------------- run registry
/** id -> { tool, target, proc, status, exitCode, startedAt, lines[], clients:Set<res> } */
const runs = new Map();

function broadcast(run, event) {
  run.lines.push(event);
  if (run.lines.length > MAX_LINES) run.lines.shift();
  const payload = `data: ${JSON.stringify(event)}\n\n`;
  for (const res of run.clients) res.write(payload);
}

function pipeLines(run, stream, tone) {
  let buf = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    buf += chunk;
    const parts = buf.split(/\r?\n/);
    buf = parts.pop() || '';
    for (const line of parts) {
      if (line.trim()) broadcast(run, { type: 'line', tone, text: line });
    }
  });
  stream.on('end', () => {
    if (buf.trim()) broadcast(run, { type: 'line', tone, text: buf });
  });
}

function finish(run, status, note) {
  if (run.status === 'running') {
    run.status = status;
    clearTimeout(run.timer);
    if (note) broadcast(run, { type: 'line', tone: status === 'complete' ? 'ok' : 'warn', text: note });
    broadcast(run, { type: 'done', status, exitCode: run.exitCode });
    for (const res of run.clients) res.end();
    run.clients.clear();
  }
}

// ---------------------------------------------------------------- API
app.get('/api/health', async (_req, res) => {
  try {
    res.json(await buildHealth(detectTools, locate));
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

// ---------------------------------------------------------------- app data
app.get('/api/data', (_req, res) => res.json(getData()));
app.post('/api/data/reset', (_req, res) => res.json(resetData()));

// ---------------------------------------------------------------- settings
app.get('/api/settings', (_req, res) => res.json(publicSettings()));

app.put('/api/settings', (req, res) => {
  try {
    res.json(updateSettings(req.body || {}));
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

app.post('/api/settings/password', (req, res) => {
  try {
    const { current, next } = req.body || {};
    res.json(changePassword(current, next));
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// Live model list for the model-override picker.
app.get('/api/settings/models', async (_req, res) => {
  let ollama = [];
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 1200);
    const r = await fetch(`${ollamaHost()}/api/tags`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (r.ok) ollama = ((await r.json()).models || []).map((m) => m.name).filter(Boolean);
  } catch { /* ollama offline */ }
  res.json({ ollama, openai: PROVIDER_MODELS.openai, claude: PROVIDER_MODELS.claude, defaults: PROVIDER_DEFAULT });
});

// Install a missing tool by running its FIXED registry install command.
// The command is a constant from tools.mjs (never user input), so running it
// through a shell is safe here.
app.post('/api/tools/:id/install', async (req, res) => {
  const tool = toolById(req.params.id);
  if (!tool) return res.status(400).json({ error: 'Unknown tool.' });

  const already = await locate(tool.bin);
  if (already) return res.status(409).json({ error: `${tool.bin} is already installed.` });

  const active = [...runs.values()].filter((r) => r.status === 'running').length;
  if (active >= MAX_CONCURRENT) return res.status(429).json({ error: 'Too many tasks running. Try again shortly.' });

  const id = randomUUID();
  const run = { id, tool: tool.id, kind: 'install', status: 'running', exitCode: null, startedAt: Date.now(), lines: [], clients: new Set() };
  runs.set(id, run);

  broadcast(run, { type: 'line', tone: 'info', text: `$ ${tool.install}` });
  broadcast(run, { type: 'line', tone: 'warn', text: 'Running the real installer. This can take a few minutes and may prompt for elevation in its own window.' });

  let proc;
  try {
    proc = spawn(tool.install, { shell: true, windowsHide: true });
  } catch (e) {
    run.exitCode = -1;
    finish(run, 'error', `Failed to launch installer: ${e.message}`);
    return res.status(500).json({ error: 'Failed to launch installer.', id });
  }
  run.proc = proc;
  pipeLines(run, proc.stdout, 'info');
  pipeLines(run, proc.stderr, 'warn');
  proc.on('error', (e) => { run.exitCode = -1; finish(run, 'error', `Installer error: ${e.message}`); });
  proc.on('close', (code) => {
    run.exitCode = code;
    const note = code === 0
      ? `Installer finished. If ${tool.bin} still shows missing after Refresh, restart the backend (npm run server) so it picks up the updated PATH.`
      : `Installer exited with code ${code}. See output above.`;
    finish(run, code === 0 ? 'complete' : 'error', note);
  });
  run.timer = setTimeout(() => {
    try { proc.kill(); } catch { /* gone */ }
    finish(run, 'stopped', 'Install exceeded the time limit and was stopped.');
  }, 10 * 60 * 1000);

  res.json({ id, tool: tool.id });
});

app.post('/api/scan/start', async (req, res) => {
  const { tool: toolId, target = '', authorized } = req.body || {};
  const tool = toolById(toolId);
  if (!tool) return res.status(400).json({ error: 'Unknown tool.' });
  if (authorized !== true) {
    return res.status(403).json({ error: 'Authorization required: confirm you are permitted to test this target.' });
  }

  const vErr = validateTarget(tool.inputType, target);
  if (vErr) return res.status(400).json({ error: vErr });

  if (tool.inputType === 'path' && !existsSync(target.trim())) {
    return res.status(400).json({ error: 'That local path does not exist on the server.' });
  }

  const resolved = await locate(tool.bin);
  if (!resolved) {
    return res.status(409).json({ error: `${tool.bin} is not installed or not on PATH.`, install: tool.install });
  }

  const active = [...runs.values()].filter((r) => r.status === 'running').length;
  if (active >= MAX_CONCURRENT) {
    return res.status(429).json({ error: 'Too many scans running. Try again shortly.' });
  }

  const id = randomUUID();
  const argv = tool.args(target.trim());
  const run = {
    id, tool: tool.id, target: target.trim(), status: 'running', exitCode: null,
    startedAt: Date.now(), lines: [], clients: new Set(),
  };
  runs.set(id, run);

  broadcast(run, { type: 'line', tone: 'info', text: `$ ${tool.bin} ${argv.join(' ')}` });

  let proc;
  try {
    proc = spawn(tool.bin, argv, { windowsHide: true });
  } catch (e) {
    run.exitCode = -1;
    finish(run, 'error', `Failed to launch ${tool.bin}: ${e.message}`);
    return res.status(500).json({ error: `Failed to launch ${tool.bin}.`, id });
  }
  run.proc = proc;

  pipeLines(run, proc.stdout, 'info');
  pipeLines(run, proc.stderr, 'warn');

  proc.on('error', (e) => { run.exitCode = -1; finish(run, 'error', `Process error: ${e.message}`); });
  proc.on('close', (code) => {
    run.exitCode = code;
    finish(run, code === 0 ? 'complete' : 'error', `Process exited with code ${code}.`);
  });

  run.timer = setTimeout(() => {
    try { proc.kill(); } catch { /* already gone */ }
    finish(run, 'stopped', `Scan exceeded time limit (${SCAN_TIMEOUT_MS / 1000}s) and was stopped.`);
  }, SCAN_TIMEOUT_MS);

  res.json({ id, tool: tool.id, target: run.target });
});

app.get('/api/scan/:id/stream', (req, res) => {
  const run = runs.get(req.params.id);
  if (!run) return res.status(404).end();

  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  res.write('retry: 2000\n\n');

  // Replay what already happened, then subscribe (or close if finished).
  for (const event of run.lines) res.write(`data: ${JSON.stringify(event)}\n\n`);
  if (run.status === 'running') {
    run.clients.add(res);
    req.on('close', () => run.clients.delete(res));
  } else {
    res.write(`data: ${JSON.stringify({ type: 'done', status: run.status, exitCode: run.exitCode })}\n\n`);
    res.end();
  }
});

app.post('/api/scan/:id/stop', (req, res) => {
  const run = runs.get(req.params.id);
  if (!run) return res.status(404).json({ error: 'Unknown scan.' });
  if (run.status === 'running' && run.proc) {
    try { run.proc.kill(); } catch { /* already gone */ }
    finish(run, 'stopped', 'Scan stopped by user.');
  }
  res.json({ ok: true, status: run.status });
});

// Drop finished runs after 10 minutes to bound memory.
setInterval(() => {
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [id, run] of runs) {
    if (run.status !== 'running' && run.startedAt < cutoff) runs.delete(id);
  }
}, 60 * 1000).unref();

app.listen(PORT, '127.0.0.1', () => {
  console.log(`CyberX-PT backend listening on http://127.0.0.1:${PORT}`);
  console.log('Tools run ONLY against targets you are authorized to test.');
});
