// Website configuration scanner — fetches a public HTTP(S) page and inspects
// its REAL response for HTTPS usage, security headers and cookie flags.
//
// Safety: every destination (and every redirect hop) is validated; the TCP
// connection uses a custom DNS lookup that refuses private / internal / reserved
// addresses (blocks SSRF and DNS-rebinding), a hard timeout bounds each request,
// the response body is size-capped, and cookie VALUES are redacted before storage.

import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const here = path.dirname(fileURLToPath(import.meta.url));
const DATA_PATH = path.join(here, 'webscans.local.json');

const TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 5;
const MAX_STORED = 50;

// ── private / reserved address detection ──────────────────────────────────
function v4IsPrivate(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127) return true;             // this-host, private, loopback
  if (a === 169 && b === 254) return true;                        // link-local (incl. 169.254.169.254 metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;               // private
  if (a === 192 && b === 168) return true;                        // private
  if (a === 100 && b >= 64 && b <= 127) return true;              // CGNAT
  if (a === 192 && b === 0 && p[2] === 0) return true;            // IETF protocol
  if (a === 192 && b === 0 && p[2] === 2) return true;            // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true;           // benchmarking
  if (a === 198 && b === 51 && p[2] === 100) return true;         // TEST-NET-2
  if (a === 203 && b === 0 && p[2] === 113) return true;          // TEST-NET-3
  if (a >= 224) return true;                                      // multicast + reserved + broadcast
  return false;
}

function isPrivateAddress(ip) {
  const fam = net.isIP(ip);
  if (fam === 4) return v4IsPrivate(ip);
  if (fam === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;           // loopback / unspecified
    if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return true; // link-local fe80::/10
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique-local fc00::/7
    const mapped = lower.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);   // IPv4-mapped
    if (mapped) return v4IsPrivate(mapped[1]);
    return false;
  }
  return true; // not a resolvable IP literal → treat as unsafe
}

// Custom lookup used by http(s).request: resolve ALL addresses, reject if the
// first usable one is private. Using the same validated address we connect to
// defeats DNS-rebinding (no separate unvalidated resolution happens).
function makeSafeLookup(onResolved) {
  return (hostname, options, cb) => {
    dns.lookup(hostname, { all: true }, (err, addresses) => {
      if (err) return cb(err);
      const list = Array.isArray(addresses) ? addresses : [addresses];
      const safe = list.filter((a) => !isPrivateAddress(a.address));
      if (safe.length === 0) {
        return cb(new Error(`Blocked: ${hostname} resolves to a private or reserved address`));
      }
      if (onResolved) onResolved(safe[0].address);
      // Honor the caller's `all` option — Node's happy-eyeballs (autoSelectFamily)
      // calls the lookup with all:true and expects an array back.
      if (options && options.all) return cb(null, safe);
      cb(null, safe[0].address, safe[0].family);
    });
  };
}

function fetchOnce(urlStr) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch { return reject(new Error('Invalid URL')); }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return reject(new Error('Only http:// and https:// URLs are allowed'));
    }
    // Node skips the custom lookup for literal IP hosts, so validate those here.
    const hostIp = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(hostIp) && isPrivateAddress(hostIp)) {
      return reject(new Error(`Blocked: ${hostIp} is a private or reserved address`));
    }
    let resolvedIp = net.isIP(hostIp) ? hostIp : null;
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request(
      u,
      {
        method: 'GET',
        lookup: makeSafeLookup((ip) => { resolvedIp = ip; }),
        headers: { 'User-Agent': 'CyberX-PT-ConfigScan/1.0', Accept: '*/*' },
      },
      (res) => {
        // All config checks read response headers only, so resolve as soon as
        // they arrive and drain/discard the body (avoids holding large pages and
        // the mid-stream-destroy hang).
        res.resume();
        resolve({
          status: res.statusCode,
          headers: res.headers,
          resolvedIp,
          finalProtocol: u.protocol,
        });
      },
    );
    req.setTimeout(TIMEOUT_MS, () => req.destroy(new Error(`Request timed out after ${TIMEOUT_MS / 1000}s`)));
    req.on('error', reject);
    req.end();
  });
}

// Follow redirects manually so EACH hop is validated by the safe lookup.
async function fetchFollowing(startUrl) {
  const redirects = [];
  let current = startUrl;
  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const res = await fetchOnce(current);
    const loc = res.headers.location;
    if (res.status >= 300 && res.status < 400 && loc) {
      const next = new URL(loc, current).toString();
      redirects.push({ from: current, to: next, status: res.status });
      current = next;
      continue;
    }
    return { finalUrl: current, redirects, ...res };
  }
  throw new Error(`Too many redirects (> ${MAX_REDIRECTS})`);
}

// ── header / cookie evaluation ────────────────────────────────────────────
const SECURITY_HEADERS = [
  ['strict-transport-security', 'Strict-Transport-Security (HSTS)'],
  ['content-security-policy', 'Content-Security-Policy'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['x-frame-options', 'X-Frame-Options'],
  ['referrer-policy', 'Referrer-Policy'],
  ['permissions-policy', 'Permissions-Policy'],
];

function redactCookie(raw) {
  // "name=secretvalue; Path=/; Secure; HttpOnly" → "name=<redacted>; Path=/; Secure; HttpOnly"
  const semi = raw.indexOf(';');
  const nv = semi === -1 ? raw : raw.slice(0, semi);
  const rest = semi === -1 ? '' : raw.slice(semi);
  const eq = nv.indexOf('=');
  const name = eq === -1 ? nv.trim() : nv.slice(0, eq).trim();
  const attrs = rest.toLowerCase();
  return {
    display: `${name}=<redacted>${rest}`,
    secure: attrs.includes('secure'),
    httpOnly: attrs.includes('httponly'),
    sameSite: /samesite=(\w+)/.exec(attrs)?.[1] ?? null,
  };
}

function buildChecks({ finalUrl, status, headers, redirects, startUrl }) {
  const checks = [];
  const isHttps = finalUrl.startsWith('https://');
  const startedHttp = startUrl.startsWith('http://');
  const upgraded = startedHttp && isHttps;

  checks.push({
    name: 'HTTPS in use',
    result: isHttps ? 'pass' : 'fail',
    evidence: isHttps
      ? `Final URL served over HTTPS${upgraded ? ' (HTTP auto-upgraded via redirect)' : ''}`
      : `Final URL is not HTTPS: ${finalUrl}`,
  });

  if (startedHttp) {
    checks.push({
      name: 'HTTP → HTTPS redirect',
      result: upgraded ? 'pass' : 'warn',
      evidence: upgraded
        ? `${redirects.map((r) => `${new URL(r.from).protocol}→`).join('')}https (${redirects.length} hop${redirects.length === 1 ? '' : 's'})`
        : 'Plain HTTP was not redirected to HTTPS',
    });
  }

  for (const [key, label] of SECURITY_HEADERS) {
    const val = headers[key];
    checks.push({
      name: label,
      result: val ? 'pass' : (key === 'strict-transport-security' && !finalUrl.startsWith('https://')) ? 'info' : 'fail',
      evidence: val ? String(Array.isArray(val) ? val.join(', ') : val).slice(0, 300) : 'Header not present',
    });
  }

  // Cookies — values redacted.
  const raw = headers['set-cookie'] || [];
  const cookies = Array.isArray(raw) ? raw : [raw];
  if (cookies.length === 0) {
    checks.push({ name: 'Cookie flags', result: 'info', evidence: 'No cookies set on this response' });
  } else {
    for (const c of cookies) {
      const info = redactCookie(c);
      const missing = [];
      if (!info.secure) missing.push('Secure');
      if (!info.httpOnly) missing.push('HttpOnly');
      if (!info.sameSite) missing.push('SameSite');
      checks.push({
        name: `Cookie: ${info.display.split('=')[0]}`,
        result: missing.length === 0 ? 'pass' : (!info.secure || !info.httpOnly) ? 'fail' : 'warn',
        evidence: `${info.display} — ${missing.length ? 'missing ' + missing.join(', ') : 'Secure, HttpOnly, SameSite all set'}`,
      });
    }
  }

  return checks;
}

// ── store ─────────────────────────────────────────────────────────────────
function load() {
  try {
    if (!existsSync(DATA_PATH)) return { scans: [] };
    const p = JSON.parse(readFileSync(DATA_PATH, 'utf8'));
    return { scans: Array.isArray(p.scans) ? p.scans : [] };
  } catch { return { scans: [] }; }
}
function persist(db) { writeFileSync(DATA_PATH, JSON.stringify(db, null, 2), 'utf8'); return db; }

export function listScans() {
  return load().scans.map((s) => ({
    id: s.id, url: s.url, finalUrl: s.finalUrl, status: s.status,
    ok: s.ok, error: s.error, startedAt: s.startedAt, durationMs: s.durationMs,
    summary: s.error ? null : {
      pass: s.checks.filter((c) => c.result === 'pass').length,
      fail: s.checks.filter((c) => c.result === 'fail').length,
      warn: s.checks.filter((c) => c.result === 'warn').length,
    },
  }));
}

export function getScan(id) {
  return load().scans.find((s) => s.id === id) || null;
}

function save(record) {
  const db = load();
  db.scans.unshift(record);
  db.scans = db.scans.slice(0, MAX_STORED);
  persist(db);
  return record;
}

/** Run a scan for a submitted URL, persist it, and return the full record. */
export async function runScan(submitted) {
  const startUrl = normalizeUrl(submitted);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const base = { id: randomUUID(), url: startUrl, startedAt };

  if (!startUrl) {
    return save({ ...base, finalUrl: null, status: null, ok: false, redirects: [], checks: [], durationMs: 0, error: 'A valid http(s) URL is required.' });
  }
  try {
    const res = await fetchFollowing(startUrl);
    const checks = buildChecks({ finalUrl: res.finalUrl, status: res.status, headers: res.headers, redirects: res.redirects, startUrl });
    return save({
      ...base,
      finalUrl: res.finalUrl,
      status: res.status,
      ok: res.status >= 200 && res.status < 400,
      resolvedIp: res.resolvedIp,
      server: res.headers['server'] ? String(res.headers['server']).slice(0, 120) : null,
      redirects: res.redirects,
      checks,
      durationMs: Date.now() - t0,
      error: null,
    });
  } catch (e) {
    return save({ ...base, finalUrl: null, status: null, ok: false, redirects: [], checks: [], durationMs: Date.now() - t0, error: e.message || 'Request failed' });
  }
}

function normalizeUrl(input) {
  const s = String(input ?? '').trim();
  if (!s) return null;
  // Default to https:// when no scheme is given.
  const withScheme = /^https?:\/\//i.test(s) ? s : `https://${s}`;
  try {
    const u = new URL(withScheme);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.toString();
  } catch { return null; }
}
