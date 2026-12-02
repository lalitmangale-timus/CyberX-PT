import { useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';

interface Props {
  open: boolean;
  onNavigate: () => void;
}

const navClass = ({ isActive }: { isActive: boolean }) => `navbtn${isActive ? ' active' : ''}`;
const subClass = ({ isActive }: { isActive: boolean }) => `subnav${isActive ? ' active' : ''}`;

export default function Sidebar({ open, onNavigate }: Props) {
  const { pathname } = useLocation();
  const [scanOpen, setScanOpen] = useState(true);
  const inScan = pathname.startsWith('/scan');

  return (
    <aside className={`sidebar${open ? ' open' : ''}`} id="sidebar">
      <div className="logo">
        <div className="logo-symbol">⬡</div>
        <div>
          <div className="brandname">Optimus CyberX</div>
          <div className="brand-sub">Cybersecurity Simplified</div>
        </div>
      </div>
      <nav className="nav" aria-label="Main navigation" onClick={(e) => (e.target as HTMLElement).closest('a') && onNavigate()}>
        <div className="section-label">Workspace</div>
        <NavLink to="/dashboard" className={navClass}><span className="navicon">▦</span> Dashboard</NavLink>
        <NavLink to="/inventory" className={navClass}><span className="navicon">⬡</span> Inventory</NavLink>
        <button
          className={`navbtn navparent${inScan ? ' active' : ''}`}
          aria-expanded={scanOpen}
          aria-controls="scanChildren"
          onClick={() => setScanOpen((o) => !o)}
        >
          <span className="parent-left"><span className="navicon">⌁</span> Scan</span>
          <span className="chevron">{scanOpen ? '⌄' : '›'}</span>
        </button>
        {scanOpen && (
          <div className="submenu" id="scanChildren">
            <NavLink to="/scan/run" className={subClass}>▶ &nbsp; Run Tools</NavLink>
            <NavLink to="/scan/sast" className={subClass}>◈ &nbsp; SAST</NavLink>
            <NavLink to="/scan/dast" className={subClass}>◎ &nbsp; DAST</NavLink>
          </div>
        )}
        <NavLink to="/findings" className={navClass}><span className="navicon">◈</span> Findings</NavLink>
        <NavLink to="/agents" className={navClass}><span className="navicon">✧</span> AI Agents</NavLink>
        <NavLink to="/report" className={navClass}><span className="navicon">▤</span> Report</NavLink>
        <NavLink to="/system-health" className={navClass}><span className="navicon">❤</span> System Health</NavLink>
        <div className="section-label">Preferences</div>
        <NavLink to="/settings" className={navClass}><span className="navicon">⚙</span> Settings</NavLink>
      </nav>
      <div className="side-bottom">
        <div className="side-user">
          <div className="avatar">CX</div>
          <div><b>Security Admin</b><small>Demo workspace</small></div>
        </div>
      </div>
    </aside>
  );
}
