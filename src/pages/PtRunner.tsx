import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useWorkflow, type StepStatus } from '../context/WorkflowContext';

// Thin view over the app-level workflow engine (WorkflowContext). The run itself
// lives at the app root, so it keeps going and streaming even if you navigate
// away and come back — this page just reflects and controls it.

const STEP_PILL: Record<StepStatus, string> = {
  pending: '', running: 'purple', complete: 'green', error: 'red', stopped: 'orange', skipped: 'orange',
};

function parseUrl(input: string): URL | null {
  const s = input.trim();
  if (!s) return null;
  try {
    const u = new URL(/^https?:\/\//i.test(s) ? s : `https://${s}`);
    return (u.protocol === 'http:' || u.protocol === 'https:') && u.hostname ? u : null;
  } catch { return null; }
}

export default function PtRunner() {
  const navigate = useNavigate();
  const { status, steps, current, activeUrl, findingsAdded, start, stop } = useWorkflow();

  const [url, setUrl] = useState('https://example.com');
  const [authorized, setAuthorized] = useState(false);
  const logRefs = useRef<(HTMLDivElement | null)[]>([]);

  const running = status === 'running';
  const target = parseUrl(url);

  useEffect(() => {
    const el = logRefs.current[current];
    if (el) el.scrollTop = el.scrollHeight;
  }, [steps, current]);

  const run = () => {
    if (!target) return;
    if (!authorized) return;
    start(url);
  };

  return (
    <>
      <p className="pageintro">
        Automated assessment <b>workflow</b>. Enter one website URL and confirm authorization — the app runs the real
        tools in sequence (<b>nmap → nuclei → ffuf</b>), streams each tool's output, and saves parsed results to Findings.
        The run continues on the server even if you switch pages.
      </p>

      {/* Target + authorization */}
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Target</h3><span className="pill purple">nmap → nuclei → ffuf</span></div>
        <label className="label" htmlFor="wf-url">Website URL</label>
        <input
          id="wf-url" className="field wide" placeholder="https://example.com" value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && !running && run()}
          disabled={running}
        />
        {target && !running && (
          <p className="smallnote" style={{ marginTop: 8 }}>
            nmap host: <code>{target.hostname}</code> · nuclei/ffuf URL: <code>{target.toString()}</code>
          </p>
        )}
        {running && activeUrl && (
          <p className="smallnote" style={{ marginTop: 8 }}>Running against <code>{activeUrl}</code></p>
        )}

        <label className="runner-auth" style={{ display: 'flex', gap: 10, alignItems: 'flex-start', marginTop: 14 }}>
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} disabled={running} />
          <span className="subtle" style={{ color: 'var(--ink)' }}>
            <b>I am authorized to test this target.</b> Only run this workflow against systems you own or have explicit
            written permission to assess. Each step executes the real binary on the server.
          </span>
        </label>

        <div className="scan-actionline" style={{ marginTop: 14 }}>
          <button className="btn" onClick={run} disabled={running || !target || !authorized}>
            {running ? '● Running workflow…' : '▶ Run assessment'}
          </button>
          <button className="btn secondary" onClick={stop} disabled={!running}>■ Stop</button>
          {status !== 'idle' && (
            <span className={`pill ${status === 'done' ? 'green' : status === 'stopped' ? 'orange' : 'purple'}`}>{status}</span>
          )}
          {status === 'done' && findingsAdded > 0 && (
            <button className="btn secondary small" onClick={() => navigate('/findings')}>
              View {findingsAdded} findings ↗
            </button>
          )}
        </div>
      </div>

      {/* Pipeline steps with live output */}
      {steps.map((s, i) => (
        <div key={s.tool} className={`card${current === i ? ' rise' : ''}`} style={{ height: 'auto', marginTop: 16 }}>
          <div className="cardhead">
            <h3>
              <span className="owasp-code" style={{ marginRight: 8 }}>{String(i + 1).padStart(2, '0')}</span>
              {s.label} <span className="subtle tiny">({s.tool})</span>
            </h3>
            <span className={`pill ${STEP_PILL[s.status]}`}>
              {s.status}{s.exitCode != null ? ` · exit ${s.exitCode}` : ''}{s.findings > 0 ? ` · ${s.findings} findings` : ''}
            </span>
          </div>
          {s.note && <p className="scan-status-text" style={{ color: 'var(--amber)' }}>{s.note}</p>}
          {(s.lines.length > 0 || s.status === 'running') && (
            <div
              className="live-log" aria-label={`${s.tool} output`}
              ref={(el) => { logRefs.current[i] = el; }}
              style={{ maxHeight: 320, overflow: 'auto', marginTop: 6 }}
            >
              {s.lines.length === 0
                ? <div className="log-line"><span className="info">› Starting {s.tool}…</span></div>
                : s.lines.map((l) => <div className="log-line" key={l.id}><span className={l.tone}>{l.text}</span></div>)}
            </div>
          )}
        </div>
      ))}
    </>
  );
}
