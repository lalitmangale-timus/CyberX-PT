// Real application data store (assets + findings), persisted to
// server/data.local.json. Starts EMPTY — scans populate it. No demo data.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const DATA_PATH = path.join(here, 'data.local.json');

const EMPTY = { assets: [], findings: [], scansCompleted: 0, remediated: 0 };

export function getData() {
  try {
    if (!existsSync(DATA_PATH)) return structuredClone(EMPTY);
    return { ...structuredClone(EMPTY), ...JSON.parse(readFileSync(DATA_PATH, 'utf8')) };
  } catch {
    return structuredClone(EMPTY);
  }
}

function save(data) {
  writeFileSync(DATA_PATH, JSON.stringify(data, null, 2), 'utf8');
  return data;
}

let nextFindingId = () => {
  const d = getData();
  return (d.findings.reduce((m, f) => Math.max(m, f.id || 0), 0) || 0) + 1;
};

/** Append findings produced by a scan. Reserved for the scan-wiring step. */
export function addFindings(items = []) {
  const d = getData();
  let id = nextFindingId();
  for (const it of items) d.findings.push({ id: id++, ...it });
  return save(d);
}

/** Append or upsert assets discovered by a scan. Reserved for the scan-wiring step. */
export function addAssets(items = []) {
  const d = getData();
  let id = (d.assets.reduce((m, a) => Math.max(m, a.id || 0), 0) || 0) + 1;
  for (const it of items) {
    const existing = d.assets.find((a) => a.name === it.name || a.ip === it.ip);
    if (existing) Object.assign(existing, it);
    else d.assets.push({ id: id++, ...it });
  }
  return save(d);
}

export function incrementScans() {
  const d = getData();
  d.scansCompleted = (d.scansCompleted || 0) + 1;
  return save(d);
}

export function resetData() {
  return save(structuredClone(EMPTY));
}
