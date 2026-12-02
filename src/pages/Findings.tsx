import { useEffect, useState } from 'react';
import { countBySeverity, severities, severityPill } from '../data/findings';
import type { Finding, Severity } from '../data/types';
import EmptyState from '../components/EmptyState';
import { useUi } from '../context/UiContext';
import { useData } from '../context/DataContext';

const kpiMeta: Record<Severity, { color: string; hint: string }> = {
  Critical: { color: 'var(--red)', hint: 'Needs immediate triage' },
  High: { color: 'var(--amber)', hint: 'Priority investigation' },
  Medium: { color: 'var(--accent)', hint: 'Scheduled remediation' },
  Low: { color: 'var(--green)', hint: 'Hygiene improvements' },
};

export default function Findings() {
  const { openModal } = useUi();
  const { findings, reload } = useData();
  const [severity, setSeverity] = useState('all');
  const [kind, setKind] = useState('all');

  // Refresh on mount so findings saved by a scan/workflow show up immediately.
  useEffect(() => { reload(); }, [reload]);

  const counts = countBySeverity(findings);
  const list = findings.filter((f) => (severity === 'all' || f.severity === severity) && (kind === 'all' || f.kind === kind));
  const hasFindings = findings.length > 0;

  const show = (f: Finding) =>
    openModal({
      title: f.title,
      body: (
        <>
          <div className="modal-row" style={{ justifyContent: 'flex-start', gap: 8 }}>
            <span className={`pill ${severityPill(f.severity)}`}>{f.severity}</span>
            <span className="pill">{f.kind}</span>
          </div>
          <p className="label">Asset</p>
          <b>{f.asset}</b>
          <div className="hintline" />
          <p className="label">Observation</p>
          <p>{f.detail}</p>
          <p className="label">Suggested remediation</p>
          <p>{f.fix}</p>
        </>
      ),
    });

  return (
    <>
      <p className="pageintro">Security findings reported by your scans. This list is empty until an assessment runs.</p>
      <div className="grid kpis">
        {counts.map(({ severity: s, count }, i) => (
          <button key={s} className={`card kpi kpi-btn rise${severity === s ? ' selected' : ''}`} aria-pressed={severity === s}
            style={{ animationDelay: `${i * 60}ms` }} onClick={() => setSeverity((cur) => (cur === s ? 'all' : s))}>
            <div style={{ color: kpiMeta[s].color }}>◆ {s.toUpperCase()}</div>
            <div className="tiny">{kpiMeta[s].hint}</div>
            <span className="number">{count}</span>
          </button>
        ))}
      </div>
      <div className="card rise" style={{ marginTop: 17, height: 'auto', animationDelay: '220ms' }}>
        <div className="cardhead">
          <h3>Finding explorer <span className="pill purple">{list.length} shown</span></h3>
          <div className="tool-filters">
            <select className="field" value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Filter by scan type">
              <option value="all">SAST + DAST</option><option>SAST</option><option>DAST</option>
            </select>
            <select className="field" value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Filter by severity">
              <option value="all">All severities</option>
              {severities.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
        </div>
        {!hasFindings ? (
          <EmptyState icon="◆" title="No findings yet" hint="Run an assessment from Scan → Run Tools — parsed findings will show up here." />
        ) : list.length === 0 ? (
          <p className="empty">No findings in this category.</p>
        ) : (
          list.map((f) => (
            <button key={f.id} className="findrow" onClick={() => show(f)}>
              <div><b>{f.title}</b><small>{f.kind} · {f.asset}</small></div>
              <span className={`pill ${severityPill(f.severity)}`}>{f.severity}</span>
            </button>
          ))
        )}
      </div>
    </>
  );
}
