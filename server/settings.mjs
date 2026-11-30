// Persistent app settings (AI/LLM providers, admin password).
// Stored in server/config.local.json (gitignored). Secrets are NEVER returned
// to the client — only a boolean "set" flag — and never logged.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.join(here, 'config.local.json');

const DEFAULTS = {
  llm: {
    provider: 'ollama',          // 'ollama' | 'openai' | 'claude'
    ollamaHost: 'http://localhost:11434',
    model: '',                   // blank = provider default
    openaiKey: '',
    anthropicKey: '',
  },
  admin: { salt: '', passwordHash: '' },
};

// Recommended / selectable models per provider (Ollama is replaced with live list).
export const PROVIDER_MODELS = {
  openai: ['gpt-4o', 'gpt-4o-mini', 'gpt-4.1'],
  claude: ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5'],
};
export const PROVIDER_DEFAULT = {
  ollama: 'qwen2.5:7b',
  openai: 'gpt-4o',
  claude: 'claude-sonnet-5-5',
};

function deepMerge(base, over) {
  const out = { ...base };
  for (const k of Object.keys(over || {})) {
    out[k] = over[k] && typeof over[k] === 'object' && !Array.isArray(over[k])
      ? deepMerge(base[k] || {}, over[k]) : over[k];
  }
  return out;
}

export function loadConfig() {
  try {
    if (!existsSync(CONFIG_PATH)) return structuredClone(DEFAULTS);
    return deepMerge(DEFAULTS, JSON.parse(readFileSync(CONFIG_PATH, 'utf8')));
  } catch {
    return structuredClone(DEFAULTS);
  }
}

function writeConfig(cfg) {
  writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), 'utf8');
}

/** Resolve the effective Ollama host: saved config → env → default. */
export function ollamaHost() {
  return loadConfig().llm.ollamaHost || process.env.OLLAMA_URL || 'http://localhost:11434';
}

/** Client-safe view: real values for non-secrets, only set/not-set for secrets. */
export function publicSettings() {
  const c = loadConfig();
  return {
    llm: {
      provider: c.llm.provider || '',
      ollamaHost: c.llm.ollamaHost || '',
      model: c.llm.model || '',
      openai: { set: !!c.llm.openaiKey },
      anthropic: { set: !!c.llm.anthropicKey },
    },
    admin: { passwordSet: !!c.admin.passwordHash },
  };
}

/** Apply a settings patch. Secret keys change only when a value is provided,
 *  and are cleared only on an explicit clear flag. */
export function updateSettings(patch = {}) {
  const c = loadConfig();
  const l = patch.llm || {};
  if (typeof l.provider === 'string') c.llm.provider = l.provider;
  if (typeof l.ollamaHost === 'string') c.llm.ollamaHost = l.ollamaHost.trim();
  if (typeof l.model === 'string') c.llm.model = l.model.trim();

  if (l.clearOpenai) c.llm.openaiKey = '';
  else if (typeof l.openaiKey === 'string' && l.openaiKey.trim()) c.llm.openaiKey = l.openaiKey.trim();

  if (l.clearAnthropic) c.llm.anthropicKey = '';
  else if (typeof l.anthropicKey === 'string' && l.anthropicKey.trim()) c.llm.anthropicKey = l.anthropicKey.trim();

  writeConfig(c);
  return publicSettings();
}

function hash(password, salt) {
  return scryptSync(password, salt, 64);
}

/** Change the admin password. If none is set yet, `current` is not required. */
export function changePassword(current, next) {
  if (typeof next !== 'string' || next.length < 8) throw new Error('New password must be at least 8 characters.');
  const c = loadConfig();
  if (c.admin.passwordHash) {
    if (!current) throw new Error('Current password is required.');
    const expected = Buffer.from(c.admin.passwordHash, 'hex');
    const got = hash(current, c.admin.salt);
    if (expected.length !== got.length || !timingSafeEqual(expected, got)) throw new Error('Current password is incorrect.');
  }
  const salt = randomBytes(16).toString('hex');
  c.admin.salt = salt;
  c.admin.passwordHash = hash(next, salt).toString('hex');
  writeConfig(c);
  return { ok: true };
}
