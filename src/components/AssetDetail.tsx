import type { NavigateFunction } from 'react-router-dom';
import type { Asset, AssetStatus } from '../data/types';
import { riskColor } from '../data/assets';

export function StatusPill({ status }: { status: AssetStatus }) {
  const tone = status === 'Critical' ? 'red' : status === 'Needs Review' ? 'orange' : 'green';
  return <span className={`pill ${tone}`}>● {status}</span>;
}

/** Builds the modal content for an asset; used by Dashboard and Inventory. */
export function assetModal(a: Asset, navigate: NavigateFunction, close: () => void) {
  const scannable = a.type === 'Web' || a.type === 'Application';
  return {
    title: a.name,
    body: (
      <>
        <div className="modal-row">
          <span className="pill purple">{a.type}</span>
          <StatusPill status={a.status} />
        </div>
        <div className="grid formgrid">
          <div className="subcard"><div className="label">IP address</div><b>{a.ip}</b></div>
          <div className="subcard"><div className="label">Department</div><b>{a.department}</b></div>
          <div className="subcard"><div className="label">Environment</div><b>{a.environment}</b></div>
          <div className="subcard"><div className="label">Owner</div><b>{a.owner}</b></div>
        </div>
        <p className="subtle" style={{ margin: '18px 0 7px' }}>
          Illustrative risk score: <b style={{ color: 'var(--ink)' }}>{a.risk}/100</b>
        </p>
        <div className="progress"><div style={{ width: `${a.risk}%`, background: riskColor(a.risk) }} /></div>
        <p className="smallnote">Fictional asset and risk metrics for demonstration only.</p>
      </>
    ),
    actions: scannable ? (
      <button className="btn" onClick={() => { close(); navigate('/scan/dast'); }}>Open DAST setup ↗</button>
    ) : undefined,
  };
}
