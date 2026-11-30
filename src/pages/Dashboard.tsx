import { useNavigate } from 'react-router-dom';
import { palette, riskColor } from '../data/assets';
import { countBySeverity, severityColors } from '../data/findings';
import { Donut, Legend, Ring, type Slice } from '../components/Charts';
import { StatusPill, assetModal } from '../components/AssetDetail';
import EmptyState from '../components/EmptyState';
import { useUi } from '../context/UiContext';
import { useData } from '../context/DataContext';

export default function Dashboard() {
  const navigate = useNavigate();
  const { openModal, closeModal } = useUi();
  const { assets, findings, scansCompleted, remediated } = useData();

  const attention = assets.filter((a) => a.status !== 'Healthy');
  const critical = assets.filter((a) => a.status === 'Critical').length;
  const top = [...assets].sort((a, b) => b.risk - a.risk).slice(0, 5);
  const hasAssets = assets.length > 0;
  const hasFindings = findings.length > 0;

  const main = ['Application', 'Database', 'Web'];
  const distribution: Slice[] = [
    ...main.map((t, i) => ({ label: t, value: assets.filter((a) => a.type === t).length, color: palette[i] })),
    { label: 'Others', value: assets.filter((a) => !main.includes(a.type)).length, color: palette[3] },
  ];
  const sevCounts = countBySeverity(findings);
  const sevSlices: Slice[] = sevCounts.map((s) => ({ label: s.severity, value: s.count, color: severityColors[s.severity] }));
  const openIssues = findings.length;
  const priority = findings.filter((f) => f.severity === 'Critical' || f.severity === 'High').length;
  const priorityPct = openIssues ? Math.round((priority / openIssues) * 100) : 0;

  const kpis = [
    { icon: '⬡', label: 'Total managed assets', value: assets.length, glow: '#13b3a435' },
    { icon: '◈', label: 'Assets requiring attention', value: attention.length, hint: critical ? `${critical} critical` : undefined, bad: true, glow: '#f36f7730' },
    { icon: '⌁', label: 'Completed assessments', value: scansCompleted, glow: '#329cc232' },
    { icon: '✓', label: 'Remediated findings', value: remediated, glow: '#26cf9c30' },
  ];

  return (
    <>
      <div className="grid kpis">
        {kpis.map((k, i) => (
          <div key={k.label} className="card kpi rise" style={{ ['--glow' as string]: k.glow, animationDelay: `${i * 60}ms` }}>
            <div className="kpi-icon">{k.icon}</div>
            <div className="tiny">{k.label}</div>
            <span className="number">{k.value}</span>
            {k.hint && <span className={`hint${k.bad ? ' bad' : ''}`}>{k.hint}</span>}
          </div>
        ))}
      </div>

      <div className="grid dashboard-grid two">
        <div className="card rise" style={{ animationDelay: '120ms' }}>
          <div className="cardhead">
            <h3>Asset distribution</h3>
            <button className="btn secondary small" onClick={() => navigate('/inventory')}>Explore inventory ↗</button>
          </div>
          {hasAssets ? (
            <div className="donut-layout">
              <Donut slices={distribution} centerValue={assets.length} centerLabel="Assets" />
              <Legend slices={distribution} />
            </div>
          ) : (
            <EmptyState icon="⬡" title="No assets yet" hint="Discovered assets will appear here after you run a scan." />
          )}
        </div>
        <div className="card rise" style={{ animationDelay: '160ms' }}>
          <div className="cardhead"><h3>Security findings trend</h3><span className="pill purple">Last 7 days</span></div>
          <EmptyState icon="◠" title="No trend data yet" hint="The findings trend builds up as assessments complete over time." />
        </div>
      </div>

      <div className="grid dashboard-grid duo">
        <div className="card rise" style={{ animationDelay: '200ms' }}>
          <div className="cardhead">
            <h3>Highest-risk assets</h3>
            <button className="btn secondary small" onClick={() => navigate('/inventory')}>View all ↗</button>
          </div>
          {hasAssets ? (
            <div className="tablewrap">
              <table className="data-table">
                <thead><tr><th>Asset</th><th>Department</th><th>Risk score</th><th>Status</th></tr></thead>
                <tbody>
                  {top.map((a) => (
                    <tr key={a.id} tabIndex={0} onClick={() => openModal(assetModal(a, navigate, closeModal))}
                      onKeyDown={(e) => e.key === 'Enter' && openModal(assetModal(a, navigate, closeModal))}>
                      <td><span className="asset-name">{a.name}<small>{a.ip}</small></span></td>
                      <td>{a.department}</td>
                      <td><span className="riskbar"><i style={{ width: `${a.risk}%`, background: riskColor(a.risk) }} /></span>{a.risk}</td>
                      <td><StatusPill status={a.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon="▤" title="No assets to rank" hint="Run a scan to discover assets and score their risk." />
          )}
        </div>
        <div className="card rise" style={{ animationDelay: '240ms' }}>
          <div className="cardhead"><h3>Finding severity</h3><span className="subtle">Open issues</span></div>
          {hasFindings ? (
            <>
              <div className="severity-layout">
                <Ring value={openIssues} percent={priorityPct} label="open" />
                <Legend slices={sevSlices} />
              </div>
              <div className="smallnote">Live severity breakdown from current findings.</div>
            </>
          ) : (
            <EmptyState icon="◆" title="No findings yet" hint="Severity breakdown appears once a scan reports findings." />
          )}
        </div>
      </div>
    </>
  );
}
