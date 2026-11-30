import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { departmentIcons, departments, environments, palette, serverTypes, typeIcons } from '../data/assets';
import { Donut, Legend, type Slice } from '../components/Charts';
import { StatusPill, assetModal } from '../components/AssetDetail';
import EmptyState from '../components/EmptyState';
import { useUi } from '../context/UiContext';
import { useData } from '../context/DataContext';
import type { Asset } from '../data/types';

type Group = 'department' | 'type';

export default function Inventory() {
  const navigate = useNavigate();
  const { openModal, closeModal } = useUi();
  const { assets } = useData();
  const [group, setGroup] = useState<Group>('department');
  const [category, setCategory] = useState<string | null>(null);
  const [view, setView] = useState<'cards' | 'table'>('cards');
  const [search, setSearch] = useState('');
  const [env, setEnv] = useState('all');

  const cats = group === 'department' ? departments : serverTypes;
  const slices: Slice[] = cats.map((c, i) => ({ label: c, value: assets.filter((a) => a[group] === c).length, color: palette[i] }));
  const max = Math.max(1, ...slices.map((s) => s.value));
  const hasAssets = assets.length > 0;

  const filtered = useMemo(() => {
    const text = search.trim().toLowerCase();
    return assets.filter((a) =>
      (!category || a[group] === category) &&
      (env === 'all' || a.environment === env) &&
      (!text || [a.name, a.ip, a.department, a.type, a.owner].join(' ').toLowerCase().includes(text)));
  }, [assets, group, category, env, search]);

  const open = (a: Asset) => openModal(assetModal(a, navigate, closeModal));
  const switchGroup = (g: Group) => { setGroup(g); setCategory(null); };
  const reset = () => { setCategory(null); setSearch(''); setEnv('all'); };

  return (
    <>
      <p className="pageintro">Explore your infrastructure visually. Group assets by department or by server type, then drill into individual servers.</p>

      <div className="grid inv-top">
        <div className="card">
          <div className="cardhead">
            <h3>Asset composition</h3>
            <span className="pill purple">{group === 'department' ? 'By department' : 'By server type'}</span>
          </div>
          {hasAssets ? (
            <div className="donut-layout">
              <Donut slices={slices} centerValue={assets.length} centerLabel="Assets" />
              <Legend slices={slices} />
            </div>
          ) : (
            <EmptyState icon="⬡" title="No assets discovered yet" hint="Assets populate here once a scan runs against your targets." />
          )}
        </div>
        <div className="card">
          <div className="cardhead"><h3>Category breakdown</h3><span className="subtle">Click categories below to filter</span></div>
          <div className="bars">
            {slices.map((s) => (
              <div key={s.label}>
                <div className="barlabel"><span>{s.label}</span><strong>{s.value} assets</strong></div>
                <div className="bartrack"><div style={{ width: `${(s.value / max) * 100}%`, background: s.color }} /></div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="tools">
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={group === 'department'} className={`tab${group === 'department' ? ' active' : ''}`} onClick={() => switchGroup('department')}>By Department</button>
          <button role="tab" aria-selected={group === 'type'} className={`tab${group === 'type' ? ' active' : ''}`} onClick={() => switchGroup('type')}>By Server Type</button>
        </div>
        <div className="tool-filters">
          <input className="field" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="⌕ Search assets, IP, owner..." aria-label="Search assets" />
          <select className="field" value={env} onChange={(e) => setEnv(e.target.value)} aria-label="Filter environment">
            <option value="all">All environments</option>
            {environments.map((e) => <option key={e}>{e}</option>)}
          </select>
          <button className="btn secondary small" onClick={reset}>Reset</button>
        </div>
      </div>

      <div className="category-grid">
        {slices.map((s) => (
          <button key={s.label} className={`cat${category === s.label ? ' selected' : ''}`} aria-pressed={category === s.label}
            onClick={() => setCategory((c) => (c === s.label ? null : s.label))}>
            <span className="cat-icon" style={{ color: s.color }}>{group === 'department' ? departmentIcons[s.label] : typeIcons[s.label]}</span>
            <h4>{s.label}</h4>
            <div className="count">{s.value} <span>assets</span></div>
            <div className="minibar"><i style={{ width: `${(s.value / max) * 100}%`, background: s.color }} /></div>
          </button>
        ))}
      </div>

      <div className="card" style={{ marginTop: 18, height: 'auto' }}>
        <div className="cardhead">
          <div>
            <h3>Asset explorer <span className="pill purple">{filtered.length} assets</span></h3>
            <span className="subtle">{category ? `Showing ${category} assets` : 'All departments & server types'}</span>
          </div>
          <div className="tabs">
            <button className={`tab${view === 'cards' ? ' active' : ''}`} onClick={() => setView('cards')}>▦ Cards</button>
            <button className={`tab${view === 'table' ? ' active' : ''}`} onClick={() => setView('table')}>☷ Table</button>
          </div>
        </div>

        {filtered.length === 0 ? (
          hasAssets
            ? <div className="empty">No matching assets. Clear a filter or try another search.</div>
            : <EmptyState icon="▦" title="No assets yet" hint="Run a scan from the SAST / DAST pages to discover and list assets here." />
        ) : view === 'cards' ? (
          <div className="asset-grid">
            {filtered.map((a) => (
              <button key={a.id} className="asset-card" onClick={() => open(a)}>
                <div className="asset-card-top">
                  <div className="symbol">{typeIcons[a.type]}</div>
                  <StatusPill status={a.status} />
                </div>
                <div className="name">{a.name}</div>
                <div className="mini">{a.ip}</div>
                <div className="foot"><span>{a.department} · {a.type}</span><span>Risk {a.risk} ↗</span></div>
              </button>
            ))}
          </div>
        ) : (
          <div className="tablewrap">
            <table className="data-table">
              <thead><tr><th>Asset</th><th>Department</th><th>Type</th><th>Environment</th><th>Risk</th><th>Status</th></tr></thead>
              <tbody>
                {filtered.map((a) => (
                  <tr key={a.id} tabIndex={0} onClick={() => open(a)} onKeyDown={(e) => e.key === 'Enter' && open(a)}>
                    <td><b>{a.name}</b><br /><span className="subtle">{a.ip}</span></td>
                    <td>{a.department}</td><td>{a.type}</td><td>{a.environment}</td><td>{a.risk}</td>
                    <td><StatusPill status={a.status} /></td>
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
