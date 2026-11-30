import { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import type { ScanKind } from '../data/types';
import { phases, useScans } from '../context/ScanContext';

interface Config {
  intro: string;
  formTitle: string;
  badge: string;
  fields: { id: string; label: string; options: string[] }[];
  disclaimer: string;
  scannedLabel: string;
  scannedFactor: number;
  eventsFactor: number;
  coreIcon: string;
  markers: string[];
  stageIcons: string[];
}

const config: Record<ScanKind, Config> = {
  sast: {
    intro: 'Analyze source code, secrets, dependencies, and misconfigurations before release.',
    formTitle: 'New SAST assessment',
    badge: 'SOURCE CODE',
    fields: [
      { id: 'sastRepo', label: 'Repository / branch', options: ['cyberx-portal / main', 'payment-service / develop', 'employee-api / main'] },
      { id: 'sastProfile', label: 'Assessment profile', options: ['AI recommended checks', 'Secrets and configuration', 'Dependencies and code rules'] },
    ],
    disclaimer: 'The demo never reads repository code. The results are fictional.',
    scannedLabel: 'Files analyzed',
    scannedFactor: 4.8,
    eventsFactor: 1.3,
    coreIcon: '⌘',
    markers: ['CODE', 'SECRETS', 'DEPENDENCIES', 'RULES'],
    stageIcons: ['◈', '⌘', '◇', '▤'],
  },
  dast: {
    intro: 'Validate an authorized web application or API with controlled dynamic checks.',
    formTitle: 'New DAST assessment',
    badge: 'WEB / API',
    fields: [
      { id: 'dastTarget', label: 'Authorized lab target', options: ['https://lab-app.example.test', 'https://demo-api.example.test'] },
      { id: 'dastProfile', label: 'Assessment profile', options: ['Safe baseline checks', 'Authenticated review (demo)', 'OWASP checks (demo)'] },
    ],
    disclaimer: 'No network requests are made to the lab target. The results are fictional.',
    scannedLabel: 'Endpoints checked',
    scannedFactor: 1.4,
    eventsFactor: 0.65,
    coreIcon: '◎',
    markers: ['HTTP', 'API', 'AUTH', 'TLS'],
    stageIcons: ['◈', '◎', '⬡', '▤'],
  },
};

const badgeText = { idle: 'Idle', running: 'Scanning', paused: 'Paused', complete: 'Completed', stopped: 'Stopped' } as const;
const markerPos = ['first', 'second', 'third', 'fourth'];

const fmt = (ms: number) => {
  const s = Math.floor(ms / 1000);
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
};

export default function Scan({ kind }: { kind: ScanKind }) {
  const navigate = useNavigate();
  const { scans, start, togglePause, stop } = useScans();
  const s = scans[kind];
  const c = config[kind];
  const p = s.percent;
  const stage = Math.min(3, Math.floor(p / 25));
  const active = s.mode === 'running' || s.mode === 'paused';
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [s.logs]);

  return (
    <>
      <p className="pageintro">{c.intro} <span className="scan-scanner-demo"> • Animated workflow simulation</span></p>

      <div className="scan-hero">
        <div className="card">
          <div className="cardhead"><h3>{c.formTitle}</h3><span className="pill purple">{c.badge}</span></div>
          <div className="formgrid">
            {c.fields.map((f) => (
              <div key={f.id}>
                <label className="label" htmlFor={f.id}>{f.label}</label>
                <select className="field wide" id={f.id} disabled={active}>
                  {f.options.map((o) => <option key={o}>{o}</option>)}
                </select>
              </div>
            ))}
          </div>
          <div className="hintline" />
          <div className="scan-actionline">
            <button className="btn" onClick={() => start(kind)} disabled={active}>▶ Start demo scan</button>
            <button className="btn secondary" onClick={() => togglePause(kind)} disabled={!active}>
              {s.mode === 'paused' ? '▶ Resume' : 'Ⅱ Pause'}
            </button>
            <button className="btn secondary" onClick={() => stop(kind)} disabled={!active}>■ Stop</button>
          </div>
          <p className="scan-status-text">{c.disclaimer}</p>
          <div className="scan-stats">
            <div className="scan-stat"><b>{Math.floor(p * c.scannedFactor)}</b><small>{c.scannedLabel}</small></div>
            <div className="scan-stat"><b>{Math.floor(p * c.eventsFactor)}</b><small>Checks simulated</small></div>
            <div className="scan-stat"><b>{fmt(s.elapsedMs)}</b><small>Demo elapsed</small></div>
          </div>
        </div>

        <div className={`card scan-visual${s.mode === 'running' ? ' running' : ''}${s.mode === 'complete' ? ' complete scan-complete-pop' : ''}`} aria-label="Animated scan illustration">
          <div className="scan-wave" />
          {c.markers.map((m, i) => <div key={m} className={`scan-marker ${markerPos[i]}`}>{m}</div>)}
          <div className="scan-orbit">
            <div className="scan-core">
              <span className="scan-core-icon">{c.coreIcon}</span>
              <strong>{p}%</strong>
              <small>{badgeText[s.mode]}</small>
            </div>
          </div>
        </div>
      </div>

      <div className="pipeline-shell">
        <div className="card">
          <div className="cardhead"><h3>Live assessment pipeline</h3><span className="pill green">{badgeText[s.mode]}</span></div>
          <div className="pipeline-list">
            {phases[kind].map((name, i) => {
              const done = p === 100 || i < stage;
              const running = s.mode === 'running' && i === stage;
              return (
                <div key={name} className={`pipeline-step${done ? ' done' : running ? ' running' : ''}`}>
                  <span className="stage-icon">{done ? '✓' : c.stageIcons[i]}</span>
                  <b>{name}</b>
                  <small>{done ? 'Complete' : running ? '● In progress' : 'Pending'}</small>
                </div>
              );
            })}
          </div>
          <div className="pipeline-track" role="progressbar" aria-label={`${kind.toUpperCase()} demonstration progress`}
            aria-valuemin={0} aria-valuemax={100} aria-valuenow={p}>
            <div className="pipeline-fill" style={{ width: `${p}%` }} />
          </div>
          <p className="scan-status-text" aria-live="polite">{s.status}</p>
          <button className="btn secondary small" onClick={() => navigate('/findings')}>View sample findings ↗</button>
        </div>

        <div className="card">
          <div className="cardhead"><h3>Live activity</h3><span className="pill purple">SIMULATED LOGS</span></div>
          <div className="live-log" ref={logRef} aria-label="Demo scan event log">
            {s.logs.map((l) => (
              <div className="log-line" key={l.id}>
                <time>{l.time}</time>
                <span className={l.tone}>› {l.msg}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
