// PT Assessments store — engagement records persisted to
// server/assessments.local.json. Standalone CyberX storage; survives restarts.
// Each assessment owns its scope, findings, evidence and retest history so the
// UI can scope every tab and the report export to the selected assessment.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const here = path.dirname(fileURLToPath(import.meta.url));
const DATA_PATH = path.join(here, 'assessments.local.json');

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const ASSESS_STATUS = ['Draft', 'In review', 'Complete'];
const FINDING_STATUS = ['Open', 'In review', 'Fixed', 'Accepted risk', 'False positive'];
const RETEST_RESULT = ['Fixed', 'Still Open'];

function load() {
  try {
    if (!existsSync(DATA_PATH)) return { assessments: [] };
    const parsed = JSON.parse(readFileSync(DATA_PATH, 'utf8'));
    return { assessments: Array.isArray(parsed.assessments) ? parsed.assessments : [] };
  } catch {
    return { assessments: [] };
  }
}

function persist(db) {
  writeFileSync(DATA_PATH, JSON.stringify(db, null, 2), 'utf8');
  return db;
}

const str = (v, max = 400) => String(v ?? '').trim().slice(0, max);
const oneOf = (v, allowed, fallback) => (allowed.includes(v) ? v : fallback);
const now = () => new Date().toISOString();

function find(db, id) {
  return db.assessments.find((a) => a.id === id) || null;
}

/** Lightweight list — counts derived from saved records, never stored. */
export function listAssessments() {
  const db = load();
  return db.assessments.map((a) => ({
    id: a.id,
    name: a.name,
    owner: a.owner,
    status: a.status,
    createdAt: a.createdAt,
    updatedAt: a.updatedAt,
    counts: {
      included: a.scope.included.length,
      excluded: a.scope.excluded.length,
      findings: a.findings.length,
      openFindings: a.findings.filter((f) => f.status === 'Open' || f.status === 'In review').length,
      evidence: a.evidence.length,
      retests: a.retests.length,
    },
  }));
}

export function getAssessment(id) {
  return find(load(), id);
}

export function createAssessment({ name, owner, scope } = {}) {
  const db = load();
  const included = Array.isArray(scope?.included) ? scope.included : [];
  const excluded = Array.isArray(scope?.excluded) ? scope.excluded : [];
  const a = {
    id: randomUUID(),
    name: str(name, 120) || 'Untitled assessment',
    owner: str(owner, 120),
    status: 'Draft',
    scope: {
      included: included.map((s) => ({ id: randomUUID(), name: str(s.name, 160), type: str(s.type, 80) })),
      excluded: excluded.map((s) => ({ id: randomUUID(), name: str(s.name, 160), type: str(s.type, 80) })),
    },
    findings: [],
    evidence: [],
    retests: [],
    createdAt: now(),
    updatedAt: now(),
  };
  db.assessments.push(a);
  persist(db);
  return a;
}

export function updateAssessment(id, patch = {}) {
  const db = load();
  const a = find(db, id);
  if (!a) return null;
  if ('name' in patch) a.name = str(patch.name, 120) || a.name;
  if ('owner' in patch) a.owner = str(patch.owner, 120);
  if ('status' in patch) a.status = oneOf(patch.status, ASSESS_STATUS, a.status);
  if (patch.scope) {
    if (Array.isArray(patch.scope.included)) {
      a.scope.included = patch.scope.included.map((s) => ({
        id: s.id || randomUUID(), name: str(s.name, 160), type: str(s.type, 80),
      }));
    }
    if (Array.isArray(patch.scope.excluded)) {
      a.scope.excluded = patch.scope.excluded.map((s) => ({
        id: s.id || randomUUID(), name: str(s.name, 160), type: str(s.type, 80),
      }));
    }
  }
  a.updatedAt = now();
  persist(db);
  return a;
}

export function deleteAssessment(id) {
  const db = load();
  const before = db.assessments.length;
  db.assessments = db.assessments.filter((a) => a.id !== id);
  if (db.assessments.length === before) return false;
  persist(db);
  return true;
}

export function addFinding(id, body = {}) {
  const db = load();
  const a = find(db, id);
  if (!a) return null;
  const f = {
    id: randomUUID(),
    title: str(body.title, 200) || 'Untitled finding',
    severity: oneOf(body.severity, SEVERITIES, 'Medium'),
    asset: str(body.asset, 160),
    impact: str(body.impact, 2000),
    fix: str(body.fix, 2000),
    owner: str(body.owner, 120),
    status: oneOf(body.status, FINDING_STATUS, 'Open'),
    createdAt: now(),
    updatedAt: now(),
  };
  a.findings.push(f);
  a.updatedAt = now();
  persist(db);
  return f;
}

export function updateFinding(id, findingId, patch = {}) {
  const db = load();
  const a = find(db, id);
  if (!a) return null;
  const f = a.findings.find((x) => x.id === findingId);
  if (!f) return null;
  if ('title' in patch) f.title = str(patch.title, 200) || f.title;
  if ('severity' in patch) f.severity = oneOf(patch.severity, SEVERITIES, f.severity);
  if ('asset' in patch) f.asset = str(patch.asset, 160);
  if ('impact' in patch) f.impact = str(patch.impact, 2000);
  if ('fix' in patch) f.fix = str(patch.fix, 2000);
  if ('owner' in patch) f.owner = str(patch.owner, 120);
  if ('status' in patch) f.status = oneOf(patch.status, FINDING_STATUS, f.status);
  f.updatedAt = now();
  a.updatedAt = now();
  persist(db);
  return f;
}

export function deleteFinding(id, findingId) {
  const db = load();
  const a = find(db, id);
  if (!a) return false;
  const before = a.findings.length;
  a.findings = a.findings.filter((f) => f.id !== findingId);
  // Evidence and retests reference a finding; drop orphans so counts stay honest.
  a.evidence = a.evidence.filter((e) => e.findingId !== findingId);
  a.retests = a.retests.filter((r) => r.findingId !== findingId);
  if (a.findings.length === before) return false;
  a.updatedAt = now();
  persist(db);
  return true;
}

export function addEvidence(id, body = {}) {
  const db = load();
  const a = find(db, id);
  if (!a) return null;
  if (!a.findings.some((f) => f.id === body.findingId)) return null; // must attach to a real finding
  const e = {
    id: randomUUID(),
    findingId: body.findingId,
    kind: body.dataUrl ? 'screenshot' : 'note',
    note: str(body.note, 2000),
    filename: str(body.filename, 200),
    // data URL kept inline — fine for a local single-user tool; cap to ~4MB.
    dataUrl: typeof body.dataUrl === 'string' ? body.dataUrl.slice(0, 4_500_000) : '',
    createdAt: now(),
  };
  a.evidence.push(e);
  a.updatedAt = now();
  persist(db);
  return e;
}

export function deleteEvidence(id, evidenceId) {
  const db = load();
  const a = find(db, id);
  if (!a) return false;
  const before = a.evidence.length;
  a.evidence = a.evidence.filter((e) => e.id !== evidenceId);
  if (a.evidence.length === before) return false;
  a.updatedAt = now();
  persist(db);
  return true;
}

export function addRetest(id, body = {}) {
  const db = load();
  const a = find(db, id);
  if (!a) return null;
  if (!a.findings.some((f) => f.id === body.findingId)) return null;
  const r = {
    id: randomUUID(),
    findingId: body.findingId,
    reviewer: str(body.reviewer, 120),
    date: str(body.date, 40) || now().slice(0, 10),
    result: oneOf(body.result, RETEST_RESULT, 'Still Open'),
    createdAt: now(),
  };
  a.retests.push(r);
  // Keep finding status coherent with the retest outcome.
  const f = a.findings.find((x) => x.id === body.findingId);
  if (f) { f.status = r.result === 'Fixed' ? 'Fixed' : 'Open'; f.updatedAt = now(); }
  a.updatedAt = now();
  persist(db);
  return r;
}

export const META = { SEVERITIES, ASSESS_STATUS, FINDING_STATUS, RETEST_RESULT };
