import { useState } from 'react';
import { severities } from '../data/findings';
import { useUi } from '../context/UiContext';
import { useData } from '../context/DataContext';
import { escapeHtml } from '../utils/escape';

const scopes = ['All assessments', 'SAST only', 'DAST only'];
const audiences = ['Executive + Technical', 'Technical team', 'Leadership summary'];

export default function Report() {
  const { notify } = useUi();
  const { findings } = useData();
  const [scope, setScope] = useState(scopes[0]);
  const [audience, setAudience] = useState(audiences[0]);
  const selected = findings.filter((f) => scope === 'All assessments' || f.kind === scope.split(' ')[0]);

  const download = () => {
    const e = escapeHtml;
    const summary = severities.map((s) => `<li><b>${s}:</b> ${selected.filter((f) => f.severity === s).length}</li>`).join('');
    const body = selected
      .map((f) => `<section><h3>${e(f.title)}</h3><b>${f.severity} · ${f.kind} · ${e(f.asset)}</b><p>${e(f.detail)}</p><p><b>Remediation:</b> ${e(f.fix)}</p></section>`)
      .join('');
    const empty = selected.length === 0;
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>CyberX-PT Security Report</title>
<style>body{font-family:Arial,sans-serif;max-width:800px;margin:50px auto;padding:0 16px;color:#102039;line-height:1.6}h1{color:#008e91}.note{background:#eef6f8;padding:14px;border-radius:9px}section{border-bottom:1px solid #ddd;padding:15px 0}</style>
</head><body><h1>CyberX-PT Security Assessment</h1>
<p><b>Scope:</b> ${e(scope)}<br><b>Audience:</b> ${e(audience)}<br><b>Generated:</b> ${new Date().toLocaleString()}</p>
${empty ? '<p class="note">No findings have been recorded yet. Run an assessment to populate this report.</p>' : `<h2>Severity summary</h2><ul>${summary}</ul><h2>Findings</h2>${body}`}</body></html>`;
    const url = URL.createObjectURL(new Blob([html], { type: 'text/html' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'CyberX-PT_Security_Report.html';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    notify('Report downloaded');
  };

  return (
    <>
      <p className="pageintro">Generate a shareable HTML report from your recorded findings.</p>
      <div className="grid duo report-grid">
        <div className="card">
          <div className="cardhead"><h3>Report builder</h3><span className="pill purple">{findings.length} findings</span></div>
          <div className="formgrid">
            <div>
              <label className="label" htmlFor="reportScope">Report scope</label>
              <select className="field wide" id="reportScope" value={scope} onChange={(e) => setScope(e.target.value)}>
                {scopes.map((s) => <option key={s}>{s}</option>)}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="reportAudience">Audience</label>
              <select className="field wide" id="reportAudience" value={audience} onChange={(e) => setAudience(e.target.value)}>
                {audiences.map((s) => <option key={s}>{s}</option>)}
              </select>
            </div>
          </div>
          <div className="hintline" />
          <button className="btn" onClick={download}>↓ Download HTML report</button>
          <p className="smallnote" style={{ marginTop: 12 }}>The exported file is a standalone HTML document you can share.</p>
        </div>
        <div className="card">
          <div className="cardhead"><h3>Included in the report</h3></div>
          <div className="steps">
            {['Summary', 'Severity mix', 'Findings', 'Remediation', 'Scope'].map((s) => <span key={s} className="step done">✓ {s}</span>)}
          </div>
          <div className="subcard">
            <b className="big-number">{selected.length}</b>
            <div className="subtle">Findings in the selected scope</div>
            <div className="progress" style={{ marginTop: 15 }}><div style={{ width: `${findings.length ? (selected.length / findings.length) * 100 : 0}%` }} /></div>
          </div>
        </div>
      </div>
    </>
  );
}
