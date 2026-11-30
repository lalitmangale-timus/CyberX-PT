import { useCallback, useEffect, useRef, useState } from 'react';
import { useUi, type Theme } from '../context/UiContext';
import {
  fetchSettings, saveSettings, fetchModels, changePassword,
  type SettingsView, type ModelsView, type SettingsPatch,
} from '../api/client';

const providers = [
  { id: 'ollama', label: 'ollama — local model (no API key, private)' },
  { id: 'openai', label: 'openai — ChatGPT / GPT (API key)' },
  { id: 'claude', label: 'claude — Anthropic (API key)' },
];

const themes: { id: Theme; name: string; desc: string }[] = [
  { id: 'dark', name: 'Dark mode', desc: 'Midnight backgrounds and teal highlights' },
  { id: 'light', name: 'Light mode', desc: 'Clean white panels and soft teal accents' },
];

function SetBadge({ set }: { set: boolean }) {
  return set ? <span className="pill green">✓ set</span> : <span className="pill">not set</span>;
}

export default function Settings() {
  const { theme, setTheme, notify } = useUi();

  // ----- AI / LLM settings -----
  const [loaded, setLoaded] = useState<SettingsView | null>(null);
  const [form, setForm] = useState<SettingsView | null>(null);
  const [models, setModels] = useState<ModelsView | null>(null);
  const [openaiKey, setOpenaiKey] = useState('');
  const [anthropicKey, setAnthropicKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [llmError, setLlmError] = useState<string | null>(null);

  // ----- password -----
  const [pwCurrent, setPwCurrent] = useState('');
  const [pwNext, setPwNext] = useState('');
  const [pwConfirm, setPwConfirm] = useState('');
  const [pwBusy, setPwBusy] = useState(false);

  const esModels = useRef(false);

  const loadAll = useCallback(async (signal?: AbortSignal) => {
    try {
      const s = await fetchSettings(signal);
      setLoaded(s);
      setForm(s);
      setLlmError(null);
    } catch {
      setLlmError('Backend offline — start it with "npm run dev". LLM settings need the backend.');
    }
    try {
      const m = await fetchModels(signal);
      setModels(m);
    } catch { /* ignore */ }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    loadAll(ctrl.signal);
    return () => ctrl.abort();
  }, [loadAll]);

  const refreshModels = async () => {
    esModels.current = true;
    try { setModels(await fetchModels()); notify('Model list refreshed'); }
    catch { notify('Could not refresh models'); }
    finally { esModels.current = false; }
  };

  if (!form || !loaded) {
    return (
      <>
        <p className="pageintro">Configure the AI providers, admin access, and appearance.</p>
        <div className="card" style={{ height: 'auto' }}><div className="empty">{llmError || 'Loading settings…'}</div></div>
        <Appearance theme={theme} setTheme={setTheme} />
      </>
    );
  }

  const setLlm = (patch: Partial<SettingsView['llm']>) => setForm({ ...form, llm: { ...form.llm, ...patch } });

  const modelOptions = (() => {
    if (!models) return [];
    if (form.llm.provider === 'openai') return models.openai;
    if (form.llm.provider === 'claude') return models.claude;
    return models.ollama;
  })();

  const dirty =
    form.llm.provider !== loaded.llm.provider ||
    form.llm.ollamaHost !== loaded.llm.ollamaHost ||
    form.llm.model !== loaded.llm.model ||
    openaiKey.trim() !== '' ||
    anthropicKey.trim() !== '';

  const save = async () => {
    setSaving(true);
    setLlmError(null);
    const patch: SettingsPatch = {
      llm: {
        provider: form.llm.provider,
        ollamaHost: form.llm.ollamaHost,
        model: form.llm.model,
        ...(openaiKey.trim() ? { openaiKey: openaiKey.trim() } : {}),
        ...(anthropicKey.trim() ? { anthropicKey: anthropicKey.trim() } : {}),
      },
    };
    try {
      const updated = await saveSettings(patch);
      setLoaded(updated);
      setForm(updated);
      setOpenaiKey('');
      setAnthropicKey('');
      notify('Settings saved');
    } catch (e) {
      setLlmError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const clearKey = async (which: 'openai' | 'anthropic') => {
    try {
      const updated = await saveSettings({ llm: which === 'openai' ? { clearOpenai: true } : { clearAnthropic: true } });
      setLoaded(updated);
      setForm(updated);
      notify(`${which === 'openai' ? 'OpenAI' : 'Anthropic'} key cleared`);
    } catch (e) {
      notify((e as Error).message);
    }
  };

  const submitPassword = async () => {
    if (pwNext.length < 8) return notify('New password must be at least 8 characters.');
    if (pwNext !== pwConfirm) return notify('New password and confirmation do not match.');
    setPwBusy(true);
    try {
      await changePassword(pwCurrent, pwNext);
      setPwCurrent(''); setPwNext(''); setPwConfirm('');
      setLoaded({ ...loaded, admin: { passwordSet: true } });
      notify('Password updated');
    } catch (e) {
      notify((e as Error).message);
    } finally {
      setPwBusy(false);
    }
  };

  return (
    <>
      <p className="pageintro">Configure the AI providers, admin access, and appearance. Secrets are stored on the backend and never shown back here.</p>

      {/* ---------- Account · Admin ---------- */}
      <section className="card health-section" style={{ height: 'auto', marginTop: 0 }}>
        <div className="section-cap">Account · Admin {loaded.admin.passwordSet ? <SetBadge set /> : <span className="pill">no password yet</span>}</div>
        <div className="set-form">
          <div className="set-field">
            <label className="label" htmlFor="pwCur">Current password {loaded.admin.passwordSet ? '' : '(not required — none set yet)'}</label>
            <input id="pwCur" type="password" className="field wide" value={pwCurrent} autoComplete="current-password"
              disabled={!loaded.admin.passwordSet} onChange={(e) => setPwCurrent(e.target.value)} />
          </div>
          <div className="set-field">
            <label className="label" htmlFor="pwNew">New password <span className="subtle">(min 8 characters)</span></label>
            <input id="pwNew" type="password" className="field wide" value={pwNext} autoComplete="new-password" onChange={(e) => setPwNext(e.target.value)} />
          </div>
          <div className="set-field">
            <label className="label" htmlFor="pwConf">Confirm new password</label>
            <input id="pwConf" type="password" className="field wide" value={pwConfirm} autoComplete="new-password" onChange={(e) => setPwConfirm(e.target.value)} />
          </div>
          <button className="btn" onClick={submitPassword} disabled={pwBusy || !pwNext || !pwConfirm}>{pwBusy ? 'Saving…' : 'Change password'}</button>
        </div>
      </section>

      {/* ---------- AI / LLM ---------- */}
      <section className="card health-section" style={{ height: 'auto' }}>
        <div className="section-cap">AI / LLM</div>
        {llmError && <div className="empty" style={{ padding: 16 }}>{llmError}</div>}

        <div className="set-row">
          <div className="set-head">
            <div><b>LLM provider</b> <SetBadge set={!!form.llm.provider} /></div>
            <code className="env-key">CYBERX_LLM_PROVIDER</code>
          </div>
          <p className="subtle set-desc">Which provider the AI layers use. <b>ollama</b> = local model (no key). <b>openai</b> = ChatGPT / GPT. <b>claude</b> = Anthropic.</p>
          <select className="field wide" value={form.llm.provider} onChange={(e) => setLlm({ provider: e.target.value })}>
            {providers.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </div>

        <div className="set-row">
          <div className="set-head">
            <div><b>Ollama host</b> <SetBadge set={!!form.llm.ollamaHost} /></div>
            <code className="env-key">CYBERX_OLLAMA_HOST</code>
          </div>
          <p className="subtle set-desc">Local Ollama server URL. No API key needed. Default is <code>http://localhost:11434</code>.</p>
          <div className="set-inline">
            <input className="field wide" value={form.llm.ollamaHost} placeholder="http://localhost:11434" onChange={(e) => setLlm({ ollamaHost: e.target.value })} />
            <button className="btn secondary small" onClick={() => setLlm({ ollamaHost: '' })}>Clear</button>
          </div>
        </div>

        <div className="set-row">
          <div className="set-head">
            <div><b>OpenAI (GPT) API key</b> <SetBadge set={loaded.llm.openai.set} /></div>
            <code className="env-key">OPENAI_API_KEY</code>
          </div>
          <p className="subtle set-desc">Enables the AI layers via ChatGPT / GPT. <a className="ok-text" href="https://platform.openai.com/api-keys" target="_blank" rel="noreferrer">How to get it →</a></p>
          <div className="set-inline">
            <input className="field wide" type="password" value={openaiKey} placeholder={loaded.llm.openai.set ? '•••••••• (stored — type to replace)' : 'Add OpenAI API key'} onChange={(e) => setOpenaiKey(e.target.value)} />
            {loaded.llm.openai.set && <button className="btn secondary small" onClick={() => clearKey('openai')}>Clear</button>}
          </div>
        </div>

        <div className="set-row">
          <div className="set-head">
            <div><b>Anthropic (Claude) API key</b> <SetBadge set={loaded.llm.anthropic.set} /></div>
            <code className="env-key">ANTHROPIC_API_KEY</code>
          </div>
          <p className="subtle set-desc">Enables the AI layers via Claude. <a className="ok-text" href="https://console.anthropic.com/settings/keys" target="_blank" rel="noreferrer">How to get it →</a></p>
          <div className="set-inline">
            <input className="field wide" type="password" value={anthropicKey} placeholder={loaded.llm.anthropic.set ? '•••••••• (stored — type to replace)' : 'Add Anthropic API key'} onChange={(e) => setAnthropicKey(e.target.value)} />
            {loaded.llm.anthropic.set && <button className="btn secondary small" onClick={() => clearKey('anthropic')}>Clear</button>}
          </div>
        </div>

        <div className="set-row">
          <div className="set-head">
            <div><b>LLM model override</b> <SetBadge set={!!form.llm.model} /></div>
            <code className="env-key">CYBERX_LLM_MODEL</code>
          </div>
          <p className="subtle set-desc">Pin a specific model id; blank uses the provider default ({models?.defaults?.[form.llm.provider] ?? '—'}).</p>
          <select className="field wide" value={form.llm.model} onChange={(e) => setLlm({ model: e.target.value })}>
            <option value="">(provider default)</option>
            {modelOptions.map((m) => <option key={m} value={m}>{m}</option>)}
            {form.llm.model && !modelOptions.includes(form.llm.model) && <option value={form.llm.model}>{form.llm.model}</option>}
          </select>
          <div className="model-meta subtle">
            {form.llm.provider === 'ollama'
              ? <>{models?.ollama.length ?? 0} live Ollama model{(models?.ollama.length ?? 0) === 1 ? '' : 's'}</>
              : <>{modelOptions.length} selectable models</>}
            {' · '}
            <button className="linkbtn" onClick={refreshModels} disabled={esModels.current}>Refresh models</button>
            {' · '}
            <button className="linkbtn" onClick={() => setLlm({ model: '' })}>use recommended default</button>
          </div>
        </div>

        <div className="save-bar">
          <span className="subtle">{dirty ? 'Unsaved changes' : 'No unsaved changes'}</span>
          <button className="btn" onClick={save} disabled={!dirty || saving}>{saving ? 'Saving…' : 'Save changes'}</button>
        </div>
      </section>

      <Appearance theme={theme} setTheme={setTheme} />
    </>
  );
}

function Appearance({ theme, setTheme }: { theme: Theme; setTheme: (t: Theme) => void }) {
  return (
    <section className="card health-section" style={{ height: 'auto' }}>
      <div className="section-cap">Appearance</div>
      <div className="formgrid">
        {themes.map((t) => (
          <div key={t.id} className={`subcard${theme === t.id ? ' selected' : ''}`}>
            <b>{t.name}</b>
            <div className="subtle" style={{ margin: '5px 0 15px' }}>{t.desc}</div>
            <button className="btn secondary small" onClick={() => setTheme(t.id)} disabled={theme === t.id}>
              {theme === t.id ? '✓ Active' : `Apply ${t.id}`}
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}
