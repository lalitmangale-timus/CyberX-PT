import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchHealth, installTool, streamScan, type HealthResponse, type ScanEvent } from '../api/client';
import { useUi } from '../context/UiContext';

interface LogLine { id: number; tone: string; text: string; }

function formatUptime(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  if (m < 60) return `${m}m ${sec % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export default function SystemHealth() {
  const { notify } = useUi();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  // Install state
  const [installingId, setInstallingId] = useState<string | null>(null);
  const [logFor, setLogFor] = useState<string | null>(null);
  const [installLines, setInstallLines] = useState<LogLine[]>([]);
  const esRef = useRef<EventSource | null>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const lineId = useRef(0);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchHealth(signal);
      setHealth(data);
      setLoading(false);
    } catch (err) {
      if ((err as Error).name === 'AbortError' || signal?.aborted) return;
      setError('Backend offline. Start it with "npm run server" (or "npm run dev" to run both).');
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    load(ctrl.signal);
    return () => { ctrl.abort(); esRef.current?.close(); };
  }, [load]);

  useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [installLines]);

  const copy = (text: string, label = 'Command copied to clipboard') => {
    navigator.clipboard?.writeText(text).then(() => notify(label), () => notify('Copy failed — select the text manually'));
  };

  const pushLine = (tone: string, text: string) =>
    setInstallLines((prev) => [...prev.slice(-300), { id: ++lineId.current, tone, text }]);

  const install = async (id: string, bin: string) => {
    esRef.current?.close();
    setInstallingId(id);
    setLogFor(id);
    setInstallLines([]);
    lineId.current = 0;
    notify(`Installing ${bin}…`);
    try {
      const { id: runId } = await installTool(id);
      const onEvent = (e: ScanEvent) => {
        if (e.type === 'line') pushLine(e.tone || 'info', e.text || '');
        else if (e.type === 'done') {
          setInstallingId(null);
          esRef.current?.close();
          notify(`${bin} install ${e.status === 'complete' ? 'finished' : e.status}`);
          load(); // re-detect; tool flips to green if now on PATH
        }
      };
      esRef.current = streamScan(runId, onEvent, () => esRef.current?.close());
    } catch (err) {
      pushLine('warn', `Error: ${(err as Error).message}`);
      setInstallingId(null);
    }
  };

  const tools = health?.tools ?? [];
  const missing = tools.filter((t) => t.status === 'missing');

  return (
    <>
      {/* ---------- Header ---------- */}
      <div className="card health-head" style={{ height: 'auto' }}>
        <div className="cardhead">
          <h3 className="tools-title"><span className="h-ico">🩺</span> System Health</h3>
          <button className="btn secondary small" onClick={() => load()} disabled={loading}>{loading ? 'Checking…' : '↻ Refresh'}</button>
        </div>
        <p className="subtle" style={{ margin: 0 }}>
          {health ? <>{health.app.name} {health.app.version} · {health.app.runtime} · {health.host.platform}. </> : null}
          Web equivalent of the <code>doctor</code> check — everything optional degrades gracefully, so a missing tool
          just disables one capability, it doesn't break the app.
        </p>
      </div>

      {error && <div className="card" style={{ height: 'auto', marginTop: 16 }}><div className="empty">{error}</div></div>}

      {health && (
        <>
          {/* ---------- Recommended next steps ---------- */}
          <section className="card health-section" style={{ height: 'auto' }}>
            <div className="section-cap">Recommended next steps</div>
            <ul className="next-steps">
              {health.nextSteps.map((s, i) => (
                <li key={i}>
                  <span>{s.text}</span>
                  {s.cmd && <button className="copy-mini" onClick={() => copy(s.cmd!)}>Copy</button>}
                </li>
              ))}
            </ul>
          </section>

          {/* ---------- External tools ---------- */}
          <section className="card health-section" style={{ height: 'auto' }}>
            <div className="section-cap">External tools · {health.available}/{health.total} available</div>
            {missing.length > 0 && (
              <div className="install-banner">
                <span>{missing.length} tool{missing.length > 1 ? 's' : ''} missing — use the Install button on each, or install them all at once:
                  <code className="banner-cmd"> install-tools</code></span>
                <button className="btn secondary small" onClick={() => copy(health.installAll, 'Install command copied')}>Copy command</button>
              </div>
            )}
            <div className="tool-list">
              {tools.map((t) => (
                <div key={t.id} className="tool-row">
                  <div className="tool-main">
                    <span className={`tool-dot ${t.status}`} />
                    <div className="tool-text">
                      <div><b className="tool-name">{t.bin}</b> <span className="subtle">{t.desc}</span></div>
                      {t.status === 'missing' && (
                        <>
                          <div className="tool-install">
                            <span className="subtle">Install:</span> <code>{t.install}</code>
                          </div>
                          <div className="tool-actions">
                            <button className="btn small" onClick={() => install(t.id, t.bin)} disabled={installingId !== null}>
                              {installingId === t.id ? '⏳ Installing…' : '⇩ Install'}
                            </button>
                            <button className="copy-mini" onClick={() => copy(t.install)}>Copy</button>
                          </div>
                          {logFor === t.id && (
                            <div className="install-log live-log" ref={logRef} aria-label={`${t.bin} install output`}>
                              {installLines.length === 0
                                ? <div className="log-line"><span className="info">› Starting installer…</span></div>
                                : installLines.map((l) => <div className="log-line" key={l.id}><span className={l.tone}>{l.text}</span></div>)}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  </div>
                  <span className={`tool-status ${t.status}`}>{t.status}</span>
                </div>
              ))}
            </div>
          </section>

          {/* ---------- Local AI engine (real Ollama probe) ---------- */}
          <section className="card health-section" style={{ height: 'auto' }}>
            <div className="section-cap">Local AI engine · {health.localAi.reachable ? `${health.localAi.models.length} model${health.localAi.models.length === 1 ? '' : 's'}` : 'offline'}</div>
            <div className="tool-row">
              <div className="tool-main">
                <span className={`tool-dot ${health.localAi.reachable ? 'found' : 'missing'}`} />
                <div className="tool-text">
                  <div><b className="tool-name">ollama</b> <span className="subtle">Local AI — keyless, private, runs on this machine ({health.localAi.url})</span></div>
                  <div className="tool-install">
                    {health.localAi.reachable
                      ? <span className="subtle">Models: {health.localAi.models.length ? health.localAi.models.join(', ') : 'none pulled yet — run “ollama pull <model>”'}</span>
                      : <span className="subtle">Not reachable. Start it with <code>ollama serve</code>, then Refresh.</span>}
                  </div>
                </div>
              </div>
              <span className={`tool-status ${health.localAi.reachable ? 'found' : 'missing'}`}>{health.localAi.reachable ? 'online' : 'offline'}</span>
            </div>
          </section>

          {/* ---------- Host & runtime (real process/OS facts) ---------- */}
          <section className="card health-section" style={{ height: 'auto' }}>
            <div className="section-cap">Host &amp; runtime</div>
            <div className="integration-grid">
              <div className="integration"><div className="int-top">App</div><div className="subtle int-sub">{health.app.name} {health.app.version}</div></div>
              <div className="integration"><div className="int-top">Runtime</div><div className="subtle int-sub">{health.app.runtime}</div></div>
              <div className="integration"><div className="int-top">Platform</div><div className="subtle int-sub">{health.host.platform} · {health.host.arch}</div></div>
              <div className="integration"><div className="int-top">CPU cores</div><div className="subtle int-sub">{health.host.cpus}</div></div>
              <div className="integration"><div className="int-top">Memory</div><div className="subtle int-sub">{(health.host.memFreeMB / 1024).toFixed(1)} / {(health.host.memTotalMB / 1024).toFixed(1)} GB free</div></div>
              <div className="integration"><div className="int-top">Backend uptime</div><div className="subtle int-sub">{formatUptime(health.host.uptimeSec)}</div></div>
              <div className="integration">
                <div className="int-top"><span className={`tool-dot ${health.browser.available ? 'found' : 'missing'}`} />Headless browser</div>
                <div className="subtle int-sub">{health.browser.available ? `${health.browser.label} (DAST engine)` : 'none detected'}</div>
              </div>
            </div>
          </section>

          {/* ---------- Integrations (real env-var checks) ---------- */}
          <section className="card health-section" style={{ height: 'auto' }}>
            <div className="section-cap">Integrations · {health.integrations.filter((i) => i.configured).length}/{health.integrations.length} configured</div>
            <div className="integration-grid">
              {health.integrations.map((it) => (
                <div key={it.id} className="integration">
                  <div className="int-top"><span className={`tool-dot ${it.configured ? 'found' : 'missing'}`} />{it.label}</div>
                  <div className="subtle int-sub">{it.configured ? 'configured' : <>set <code>{it.env}</code> to enable</>}</div>
                </div>
              ))}
            </div>
            <div className="int-foot subtle">Credentials are read from the backend environment at runtime; none are stored by the app.</div>
          </section>
        </>
      )}
    </>
  );
}
