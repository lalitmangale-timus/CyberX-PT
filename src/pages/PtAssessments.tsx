import { useMemo, useState } from 'react';
import { useAssessments } from '../context/AssessmentContext';
import { useUi } from '../context/UiContext';
import EmptyState from '../components/EmptyState';
import { escapeHtml } from '../utils/escape';
import type { Assessment, PtSeverity, PtFinding } from '../api/assessments';

const TABS = ['Overview', 'Scope & Assets', 'Findings', 'Evidence', 'Retest History', 'Reports'] as const;
type Tab = typeof TABS[number];

const sevPill = (s: PtSeverity) =>
  s === 'Critical' || s === 'High' ? 'red' : s === 'Medium' ? 'orange' : s === 'Low' ? 'green' : 'purple';
const statusPill = (s: string) =>
  s === 'Open' ? 'red' : s === 'In review' ? 'orange' : s === 'Fixed' ? 'green' : 'purple';
const isOpen = (f: PtFinding) => f.status === 'Open' || f.status === 'In review';

export default function PtAssessments() {
  const { list, selectedId, current, loading, offline, select, create } = useAssessments();
  const { notify } = useUi();
  const [tab, setTab] = useState<Tab>('Overview');
  const [creating, setCreating] = useState(false);

  if (loading) return <p className="pageintro">Loading assessments…</p>;

  const hasAny = list.length > 0;

  return (
    <>
      <p className="pageintro">
        Plan and track penetration-test engagements. Every tab and export below is scoped to the selected assessment.
        {offline && <span className="pill red" style={{ marginLeft: 8 }}>Backend offline</span>}
      </p>

      <div className="cardhead" style={{ marginBottom: 14, gap: 12, flexWrap: 'wrap' }}>
        <select
          className="field"
          style={{ minWidth: 260, fontWeight: 700 }}
          value={selectedId ?? ''}
          disabled={!hasAny}
          onChange={(e) => select(e.target.value)}
          aria-label="Select assessment"
        >
          {!hasAny && <option value="">No assessments yet</option>}
          {list.map((a) => (
            <option key={a.id} value={a.id}>{a.name} — {a.status}</option>
          ))}
        </select>
        <button className="btn" onClick={() => setCreating((v) => !v)}>+ New Assessment</button>
      </div>

      {creating && (
        <NewAssessmentForm
          onCancel={() => setCreating(false)}
          onCreate={async (input) => {
            await create(input);
            setCreating(false);
            setTab('Overview');
            notify('Assessment created (Draft)');
          }}
        />
      )}

      {!hasAny && !creating && (
        <div className="card" style={{ height: 'auto' }}>
          <EmptyState
            icon="🎯"
            title="No PT assessments yet"
            hint="Create your first assessment to record scope, findings, evidence and retests."
            action={<button className="btn" onClick={() => setCreating(true)}>+ New Assessment</button>}
          />
        </div>
      )}

      {hasAny && current && (
        <>
          <div className="tabs" role="tablist" style={{ marginBottom: 16, flexWrap: 'wrap', display: 'flex' }}>
            {TABS.map((t) => (
              <button key={t} role="tab" aria-selected={tab === t}
                className={`tab${tab === t ? ' active' : ''}`} onClick={() => setTab(t)}>{t}</button>
            ))}
          </div>

          {tab === 'Overview' && <Overview a={current} onJump={setTab} />}
          {tab === 'Scope & Assets' && <ScopeTab a={current} />}
          {tab === 'Findings' && <FindingsTab a={current} />}
          {tab === 'Evidence' && <EvidenceTab a={current} />}
          {tab === 'Retest History' && <RetestTab a={current} />}
          {tab === 'Reports' && <ReportsTab a={current} />}
        </>
      )}
    </>
  );
}

// ─────────────────────────────────────────────────────────── New Assessment
function NewAssessmentForm({ onCreate, onCancel }: {
  onCreate: (input: { name: string; owner: string; scope: { included: { name: string; type: string }[]; excluded: { name: string; type: string }[] } }) => Promise<void>;
  onCancel: () => void;
}) {
  const [name, setName] = useState('');
  const [owner, setOwner] = useState('');
  const [scope, setScope] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try {
      const included = scope.split('\n').map((s) => s.trim()).filter(Boolean).map((n) => ({ name: n, type: 'In scope' }));
      await onCreate({ name: name.trim(), owner: owner.trim(), scope: { included, excluded: [] } });
    } finally { setBusy(false); }
  };

  return (
    <div className="card rise" style={{ height: 'auto', marginBottom: 16 }}>
      <div className="cardhead"><h3>New assessment</h3><span className="pill">Draft</span></div>
      <div className="formgrid">
        <div>
          <label className="label" htmlFor="na-name">Assessment name *</label>
          <input id="na-name" className="field wide" value={name} onChange={(e) => setName(e.target.value)} placeholder="Customer Portal Review" />
        </div>
        <div>
          <label className="label" htmlFor="na-owner">Owner</label>
          <input id="na-owner" className="field wide" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Lead tester" />
        </div>
      </div>
      <div style={{ marginTop: 12 }}>
        <label className="label" htmlFor="na-scope">In-scope assets (one per line)</label>
        <textarea id="na-scope" className="field wide" rows={3} value={scope} onChange={(e) => setScope(e.target.value)} placeholder={'Customer portal\nWeb application'} />
      </div>
      <div className="modal-row" style={{ justifyContent: 'flex-end', gap: 10, marginTop: 14 }}>
        <button className="btn secondary" onClick={onCancel} disabled={busy}>Cancel</button>
        <button className="btn" onClick={submit} disabled={busy || !name.trim()}>{busy ? 'Saving…' : 'Create assessment'}</button>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────── Overview
function Overview({ a, onJump }: { a: Assessment; onJump: (t: Tab) => void }) {
  const open = a.findings.filter(isOpen);
  const kpis = [
    { label: 'Assessment status', value: a.status, icon: '📋' },
    { label: 'In-scope assets', value: String(a.scope.included.length), icon: '🗂' },
    { label: 'Open findings', value: String(open.length), icon: '⚠' },
  ];
  return (
    <>
      <div className="grid trio" style={{ gridTemplateColumns: 'repeat(3, minmax(0,1fr))' }}>
        {kpis.map((k) => (
          <div key={k.label} className="card" style={{ height: 'auto' }}>
            <div className="subtle">{k.icon} {k.label}</div>
            <b className="big-number" style={{ color: 'var(--accent)', marginTop: 6 }}>{k.value}</b>
          </div>
        ))}
      </div>
      <div className="card rise" style={{ height: 'auto', marginTop: 16 }}>
        <div className="cardhead"><h3>Open findings <span className="pill purple">{open.length}</span></h3></div>
        {open.length === 0 ? (
          <EmptyState compact icon="✓" title="No open findings" hint="Record issues in the Findings tab."
            action={<button className="btn small" onClick={() => onJump('Findings')}>Go to Findings</button>} />
        ) : (
          <div className="tablewrap">
            <table className="table" style={{ width: '100%' }}>
              <thead><tr><th>Finding</th><th>Asset</th><th>Severity</th><th>Status</th></tr></thead>
              <tbody>
                {open.map((f) => (
                  <tr key={f.id}>
                    <td>{f.title}</td>
                    <td>{f.asset || '—'}</td>
                    <td><span className={`pill ${sevPill(f.severity)}`}>{f.severity}</span></td>
                    <td><span className={`pill ${statusPill(f.status)}`}>{f.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

// ─────────────────────────────────────────────────────────── Scope & Assets
function ScopeTab({ a }: { a: Assessment }) {
  const { patch } = useAssessments();
  const { notify } = useUi();
  const toText = (items: { name: string; type: string }[]) => items.map((i) => i.name).join('\n');
  const [inc, setInc] = useState(toText(a.scope.included));
  const [exc, setExc] = useState(toText(a.scope.excluded));
  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true);
    try {
      const toItems = (t: string, type: string) => t.split('\n').map((s) => s.trim()).filter(Boolean).map((n) => ({ name: n, type }));
      await patch({ scope: { included: toItems(inc, 'In scope'), excluded: toItems(exc, 'Excluded') } });
      notify('Scope saved');
    } finally { setBusy(false); }
  };

  return (
    <>
      <div className="grid duo" style={{ gridTemplateColumns: 'repeat(2, minmax(0,1fr))' }}>
        <div className="card" style={{ height: 'auto' }}>
          <div className="cardhead"><h3>Included assets</h3><span className="pill green">{a.scope.included.length}</span></div>
          <textarea className="field wide" rows={8} value={inc} onChange={(e) => setInc(e.target.value)} placeholder={'One asset per line'} />
        </div>
        <div className="card" style={{ height: 'auto' }}>
          <div className="cardhead"><h3>Excluded assets</h3><span className="pill red">{a.scope.excluded.length}</span></div>
          <textarea className="field wide" rows={8} value={exc} onChange={(e) => setExc(e.target.value)} placeholder={'One asset per line'} />
        </div>
      </div>
      <div className="modal-row" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
        <button className="btn" onClick={save} disabled={busy}>{busy ? 'Saving…' : 'Save scope'}</button>
      </div>
    </>
  );
}

// ─────────────────────────────────────────────────────────── Findings
const BLANK_FINDING: Partial<PtFinding> = { title: '', severity: 'Medium', asset: '', impact: '', fix: '', owner: '', status: 'Open' };

function FindingsTab({ a }: { a: Assessment }) {
  const { meta, addFinding, patchFinding, deleteFinding } = useAssessments();
  const { notify } = useUi();
  const [form, setForm] = useState<Partial<PtFinding>>(BLANK_FINDING);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof PtFinding, v: string) => setForm((f) => ({ ...f, [k]: v }));

  const add = async () => {
    if (!form.title?.trim()) return;
    setBusy(true);
    try { await addFinding(form); setForm(BLANK_FINDING); notify('Finding recorded'); }
    finally { setBusy(false); }
  };

  return (
    <>
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Record a finding</h3></div>
        <div className="formgrid">
          <div>
            <label className="label">Title *</label>
            <input className="field wide" value={form.title ?? ''} onChange={(e) => set('title', e.target.value)} placeholder="Missing security header" />
          </div>
          <div>
            <label className="label">Asset</label>
            <input className="field wide" value={form.asset ?? ''} onChange={(e) => set('asset', e.target.value)} placeholder="Customer portal" />
          </div>
          <div>
            <label className="label">Severity</label>
            <select className="field wide" value={form.severity} onChange={(e) => set('severity', e.target.value)}>
              {meta.SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Owner</label>
            <input className="field wide" value={form.owner ?? ''} onChange={(e) => set('owner', e.target.value)} placeholder="Remediation owner" />
          </div>
        </div>
        <div className="formgrid" style={{ marginTop: 12 }}>
          <div>
            <label className="label">Impact</label>
            <textarea className="field wide" rows={2} value={form.impact ?? ''} onChange={(e) => set('impact', e.target.value)} />
          </div>
          <div>
            <label className="label">Fix / remediation</label>
            <textarea className="field wide" rows={2} value={form.fix ?? ''} onChange={(e) => set('fix', e.target.value)} />
          </div>
        </div>
        <div className="modal-row" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
          <button className="btn" onClick={add} disabled={busy || !form.title?.trim()}>{busy ? 'Saving…' : '+ Add finding'}</button>
        </div>
      </div>

      <div className="card rise" style={{ height: 'auto', marginTop: 16 }}>
        <div className="cardhead"><h3>Findings <span className="pill purple">{a.findings.length}</span></h3></div>
        {a.findings.length === 0 ? (
          <EmptyState compact icon="◌" title="No findings recorded" hint="Add the first finding above." />
        ) : (
          <div className="tablewrap">
            <table className="table" style={{ width: '100%' }}>
              <thead><tr><th>Finding</th><th>Asset</th><th>Severity</th><th>Owner</th><th>Status</th><th /></tr></thead>
              <tbody>
                {a.findings.map((f) => (
                  <tr key={f.id}>
                    <td title={`${f.impact}\n\nFix: ${f.fix}`}>{f.title}</td>
                    <td>{f.asset || '—'}</td>
                    <td><span className={`pill ${sevPill(f.severity)}`}>{f.severity}</span></td>
                    <td>{f.owner || '—'}</td>
                    <td>
                      <select className="field" style={{ padding: '5px 8px', fontSize: 12 }} value={f.status}
                        onChange={(e) => patchFinding(f.id, { status: e.target.value as PtFinding['status'] })}>
                        {meta.FINDING_STATUS.map((s) => <option key={s}>{s}</option>)}
                      </select>
                    </td>
                    <td><button className="btn secondary small" onClick={() => deleteFinding(f.id)} title="Delete finding">✕</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

// ─────────────────────────────────────────────────────────── Evidence
function EvidenceTab({ a }: { a: Assessment }) {
  const { addEvidence, deleteEvidence } = useAssessments();
  const { notify } = useUi();
  const [findingId, setFindingId] = useState(a.findings[0]?.id ?? '');
  const [note, setNote] = useState('');
  const [file, setFile] = useState<{ dataUrl: string; filename: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const onFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return setFile(null);
    const reader = new FileReader();
    reader.onload = () => setFile({ dataUrl: String(reader.result), filename: f.name });
    reader.readAsDataURL(f);
  };

  const save = async () => {
    if (!findingId || (!note.trim() && !file)) return;
    setBusy(true);
    try {
      await addEvidence({ findingId, note: note.trim(), dataUrl: file?.dataUrl, filename: file?.filename });
      setNote(''); setFile(null);
      (document.getElementById('ev-file') as HTMLInputElement | null)?.value && ((document.getElementById('ev-file') as HTMLInputElement).value = '');
      notify('Evidence attached');
    } finally { setBusy(false); }
  };

  const titleFor = (id: string) => a.findings.find((f) => f.id === id)?.title ?? 'Unknown finding';

  if (a.findings.length === 0) {
    return <div className="card" style={{ height: 'auto' }}><EmptyState compact icon="📎" title="No findings to attach evidence to" hint="Record a finding first, then attach screenshots or notes here." /></div>;
  }

  return (
    <>
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Attach evidence</h3></div>
        <div className="formgrid">
          <div>
            <label className="label">Finding</label>
            <select className="field wide" value={findingId} onChange={(e) => setFindingId(e.target.value)}>
              {a.findings.map((f) => <option key={f.id} value={f.id}>{f.title}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Screenshot (optional)</label>
            <input id="ev-file" className="field wide" type="file" accept="image/*" onChange={onFile} />
          </div>
        </div>
        <div style={{ marginTop: 12 }}>
          <label className="label">Note</label>
          <textarea className="field wide" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="What this evidence shows" />
        </div>
        <div className="modal-row" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
          <button className="btn" onClick={save} disabled={busy || !findingId || (!note.trim() && !file)}>{busy ? 'Saving…' : '+ Attach evidence'}</button>
        </div>
      </div>

      <div className="card rise" style={{ height: 'auto', marginTop: 16 }}>
        <div className="cardhead"><h3>Evidence <span className="pill purple">{a.evidence.length}</span></h3></div>
        {a.evidence.length === 0 ? (
          <EmptyState compact icon="◌" title="No evidence attached" />
        ) : (
          <div className="grid" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(220px,1fr))' }}>
            {a.evidence.map((e) => (
              <div key={e.id} className="subcard">
                <div className="cardhead" style={{ marginBottom: 8 }}>
                  <b style={{ fontSize: 12 }}>{titleFor(e.findingId)}</b>
                  <button className="btn secondary small" onClick={() => deleteEvidence(e.id)}>✕</button>
                </div>
                {e.dataUrl && <img src={e.dataUrl} alt={e.filename} style={{ width: '100%', borderRadius: 8, border: '1px solid var(--line)' }} />}
                {e.note && <p className="subtle" style={{ marginTop: 8 }}>{e.note}</p>}
                <div className="tiny subtle" style={{ marginTop: 6 }}>{e.kind}{e.filename ? ` · ${e.filename}` : ''}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}

// ─────────────────────────────────────────────────────────── Retest History
function RetestTab({ a }: { a: Assessment }) {
  const { meta, addRetest } = useAssessments();
  const { notify } = useUi();
  const [findingId, setFindingId] = useState(a.findings[0]?.id ?? '');
  const [reviewer, setReviewer] = useState('');
  const [date, setDate] = useState(new Date().toISOString().slice(0, 10));
  const [result, setResult] = useState<'Fixed' | 'Still Open'>('Fixed');
  const [busy, setBusy] = useState(false);

  const save = async () => {
    if (!findingId) return;
    setBusy(true);
    try { await addRetest({ findingId, reviewer: reviewer.trim(), date, result }); setReviewer(''); notify('Retest recorded'); }
    finally { setBusy(false); }
  };
  const titleFor = (id: string) => a.findings.find((f) => f.id === id)?.title ?? 'Unknown finding';

  if (a.findings.length === 0) {
    return <div className="card" style={{ height: 'auto' }}><EmptyState compact icon="🔁" title="No findings to retest" hint="Record a finding first." /></div>;
  }

  return (
    <>
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Record a retest</h3></div>
        <div className="formgrid">
          <div>
            <label className="label">Finding</label>
            <select className="field wide" value={findingId} onChange={(e) => setFindingId(e.target.value)}>
              {a.findings.map((f) => <option key={f.id} value={f.id}>{f.title}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Reviewer</label>
            <input className="field wide" value={reviewer} onChange={(e) => setReviewer(e.target.value)} placeholder="Who retested" />
          </div>
          <div>
            <label className="label">Date</label>
            <input className="field wide" type="date" value={date} onChange={(e) => setDate(e.target.value)} />
          </div>
          <div>
            <label className="label">Result</label>
            <select className="field wide" value={result} onChange={(e) => setResult(e.target.value as 'Fixed' | 'Still Open')}>
              {meta.RETEST_RESULT.map((r) => <option key={r}>{r}</option>)}
            </select>
          </div>
        </div>
        <div className="modal-row" style={{ justifyContent: 'flex-end', marginTop: 14 }}>
          <button className="btn" onClick={save} disabled={busy || !findingId}>{busy ? 'Saving…' : '+ Add retest'}</button>
        </div>
      </div>

      <div className="card rise" style={{ height: 'auto', marginTop: 16 }}>
        <div className="cardhead"><h3>Retest history <span className="pill purple">{a.retests.length}</span></h3></div>
        {a.retests.length === 0 ? (
          <EmptyState compact icon="◌" title="No retests recorded" />
        ) : (
          <div className="tablewrap">
            <table className="table" style={{ width: '100%' }}>
              <thead><tr><th>Finding</th><th>Reviewer</th><th>Date</th><th>Result</th></tr></thead>
              <tbody>
                {[...a.retests].reverse().map((r) => (
                  <tr key={r.id}>
                    <td>{titleFor(r.findingId)}</td>
                    <td>{r.reviewer || '—'}</td>
                    <td>{r.date}</td>
                    <td><span className={`pill ${r.result === 'Fixed' ? 'green' : 'red'}`}>{r.result}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

// ─────────────────────────────────────────────────────────── Reports
function ReportsTab({ a }: { a: Assessment }) {
  const { notify } = useUi();
  const sevOrder: PtSeverity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const counts = useMemo(() => sevOrder.map((s) => ({ s, n: a.findings.filter((f) => f.severity === s).length })), [a]);

  const download = () => {
    const e = escapeHtml;
    const summary = counts.filter((c) => c.n > 0).map((c) => `<li><b>${c.s}:</b> ${c.n}</li>`).join('') || '<li>No findings</li>';
    const body = a.findings.map((f) => `<section><h3>${e(f.title)}</h3>
<b>${e(f.severity)} · ${e(f.status)}${f.asset ? ' · ' + e(f.asset) : ''}${f.owner ? ' · owner: ' + e(f.owner) : ''}</b>
${f.impact ? `<p><b>Impact:</b> ${e(f.impact)}</p>` : ''}${f.fix ? `<p><b>Fix:</b> ${e(f.fix)}</p>` : ''}</section>`).join('');
    const retests = a.retests.length
      ? `<h2>Retest history</h2><ul>${a.retests.map((r) => `<li>${e(a.findings.find((f) => f.id === r.findingId)?.title ?? 'Finding')} — ${e(r.result)} (${e(r.reviewer || 'n/a')}, ${e(r.date)})</li>`).join('')}</ul>`
      : '';
    const scope = `<h2>Scope</h2><p><b>Included:</b> ${a.scope.included.map((s) => e(s.name)).join(', ') || 'None'}<br><b>Excluded:</b> ${a.scope.excluded.map((s) => e(s.name)).join(', ') || 'None'}</p>`;
    const empty = a.findings.length === 0;
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>${e(a.name)} — PT Report</title>
<style>body{font-family:Arial,sans-serif;max-width:800px;margin:50px auto;padding:0 16px;color:#102039;line-height:1.6}h1{color:#008e91}.note{background:#eef6f8;padding:14px;border-radius:9px}section{border-bottom:1px solid #ddd;padding:15px 0}</style>
</head><body><h1>${e(a.name)}</h1>
<p><b>Status:</b> ${e(a.status)}<br><b>Owner:</b> ${e(a.owner || 'n/a')}<br><b>Generated:</b> ${new Date().toLocaleString()}</p>
${scope}
${empty ? '<p class="note">No findings recorded for this assessment yet.</p>' : `<h2>Severity summary</h2><ul>${summary}</ul><h2>Findings</h2>${body}${retests}`}</body></html>`;
    const url = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `${a.name.replace(/[^a-z0-9]+/gi, '_')}_PT_Report.html`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    notify('Report downloaded');
  };

  return (
    <div className="grid duo report-grid" style={{ gridTemplateColumns: 'repeat(2, minmax(0,1fr))' }}>
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Report builder</h3><span className="pill purple">{a.findings.length} findings</span></div>
        <p className="subtle">Standalone HTML report for <b>{a.name}</b>, scoped to this assessment's findings, scope and retests.</p>
        <div className="hintline" />
        <button className="btn" onClick={download}>↓ Download HTML report</button>
      </div>
      <div className="card" style={{ height: 'auto' }}>
        <div className="cardhead"><h3>Severity mix</h3></div>
        <ul style={{ listStyle: 'none', padding: 0, margin: 0 }}>
          {counts.map((c) => (
            <li key={c.s} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--line)' }}>
              <span><span className={`pill ${sevPill(c.s)}`}>{c.s}</span></span>
              <b>{c.n}</b>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
