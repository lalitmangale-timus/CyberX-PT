import { useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import Sidebar from './Sidebar';
import { useUi } from '../context/UiContext';

const titles: Record<string, [string, string]> = {
  '/dashboard': ['Workspace / Overview', 'Security Dashboard'],
  '/inventory': ['Workspace / Inventory', 'Asset Inventory'],
  '/scan/run': ['Workspace / Scan / Run Tools', 'PT Tool Runner'],
  '/scan/sast': ['Workspace / Scan / SAST', 'SAST Scanner'],
  '/scan/dast': ['Workspace / Scan / DAST', 'DAST Scanner'],
  '/scan/history': ['Workspace / Scan / History', 'Assessment History'],
  '/findings': ['Workspace / Findings', 'Security Findings'],
  '/agents': ['Workspace / AI Agents', 'AI Agent Center'],
  '/report': ['Workspace / Report', 'Reports'],
  '/system-health': ['Workspace / System Health', 'System Health'],
  '/settings': ['Preferences / Settings', 'Settings'],
};

const helpItems: [string, string][] = [
  ['Dashboard', 'Charts and KPIs'],
  ['Inventory', 'Group by department or server type, filter by category, search, open asset details'],
  ['Scan', 'Simulated SAST and DAST progress with pause, resume and stop'],
  ['Findings', 'Severity filter and finding details'],
  ['AI Agents', 'Specialist agent roles'],
  ['Report', 'Download a sample HTML report'],
  ['Settings', 'Light and dark theme'],
];

export default function Layout() {
  const { pathname } = useLocation();
  const { theme, toggleTheme, openModal } = useUi();
  const [menuOpen, setMenuOpen] = useState(false);
  const [crumb, title] = titles[pathname] ?? ['Workspace', 'CyberX-PT'];

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'smooth' });
    document.title = `${title} | Optimus CyberX`;
  }, [pathname, title]);

  const showHelp = () =>
    openModal({
      title: 'How to use CyberX-PT',
      body: (
        <>
          <div className="help-list">
            {helpItems.map(([k, v]) => (
              <div key={k} className="subcard"><b>{k}</b><div className="subtle">{v}</div></div>
            ))}
          </div>
          <p className="smallnote" style={{ marginTop: 14 }}>All information is synthetic; no backend or scanners are connected.</p>
        </>
      ),
    });

  return (
    <div className="app">
      <Sidebar open={menuOpen} onNavigate={() => setMenuOpen(false)} />
      {menuOpen && <div className="sidebar-scrim" onClick={() => setMenuOpen(false)} />}
      <main className="main">
        <header className="top">
          <div className="top-left">
            <button className="iconbtn mobile-menu" onClick={() => setMenuOpen((o) => !o)} aria-label="Toggle navigation">☰</button>
            <div>
              <div className="eyebrow">{crumb}</div>
              <h1 className="heading">{title}</h1>
            </div>
          </div>
          <div className="topactions">
            <span className="pill purple">● DEV BUILD</span>
            <button className="iconbtn" onClick={toggleTheme} title="Switch light / dark theme">
              <span>{theme === 'dark' ? '☀' : '☾'}</span>
              <span className="theme-label">{theme === 'dark' ? 'Light mode' : 'Dark mode'}</span>
            </button>
            <button className="iconbtn" onClick={showHelp} title="How to use" aria-label="Help">?</button>
          </div>
        </header>
        <div className="page" key={pathname}>
          <Outlet />
        </div>
      </main>
    </div>
  );
}
