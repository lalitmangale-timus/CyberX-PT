// Client for the PT Assessments backend (server/assessments.mjs).
// All records are scoped to one assessment and persisted server-side.

export type PtSeverity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
export type AssessmentStatus = 'Draft' | 'In review' | 'Complete';
export type FindingStatus = 'Open' | 'In review' | 'Fixed' | 'Accepted risk' | 'False positive';
export type RetestResult = 'Fixed' | 'Still Open';

export interface ScopeItem { id: string; name: string; type: string; }

export interface PtFinding {
  id: string;
  title: string;
  severity: PtSeverity;
  asset: string;
  impact: string;
  fix: string;
  owner: string;
  status: FindingStatus;
  createdAt: string;
  updatedAt: string;
}

export interface Evidence {
  id: string;
  findingId: string;
  kind: 'note' | 'screenshot';
  note: string;
  filename: string;
  dataUrl: string;
  createdAt: string;
}

export interface Retest {
  id: string;
  findingId: string;
  reviewer: string;
  date: string;
  result: RetestResult;
  createdAt: string;
}

export interface Assessment {
  id: string;
  name: string;
  owner: string;
  status: AssessmentStatus;
  scope: { included: ScopeItem[]; excluded: ScopeItem[] };
  findings: PtFinding[];
  evidence: Evidence[];
  retests: Retest[];
  createdAt: string;
  updatedAt: string;
}

export interface AssessmentSummary {
  id: string;
  name: string;
  owner: string;
  status: AssessmentStatus;
  createdAt: string;
  updatedAt: string;
  counts: { included: number; excluded: number; findings: number; openFindings: number; evidence: number; retests: number };
}

export interface AssessmentMeta {
  SEVERITIES: PtSeverity[];
  ASSESS_STATUS: AssessmentStatus[];
  FINDING_STATUS: FindingStatus[];
  RETEST_RESULT: RetestResult[];
}

async function asError(res: Response): Promise<string> {
  try { return (await res.json()).error || `Request failed (${res.status})`; }
  catch { return `Request failed (${res.status})`; }
}

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(await asError(res));
  return res.json();
}

const body = (method: string, data: unknown) => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(data),
});

export async function listAssessments(signal?: AbortSignal): Promise<{ assessments: AssessmentSummary[]; meta: AssessmentMeta }> {
  return json(await fetch('/api/assessments', { signal }));
}
export async function getAssessment(id: string, signal?: AbortSignal): Promise<Assessment> {
  return json(await fetch(`/api/assessments/${id}`, { signal }));
}
export async function createAssessment(input: { name: string; owner: string; scope?: { included: { name: string; type: string }[]; excluded: { name: string; type: string }[] } }): Promise<Assessment> {
  return json(await fetch('/api/assessments', body('POST', input)));
}
export interface AssessmentPatch {
  name?: string;
  owner?: string;
  status?: AssessmentStatus;
  // Scope items may omit id on write — the server assigns one.
  scope?: { included: { name: string; type: string }[]; excluded: { name: string; type: string }[] };
}
export async function patchAssessment(id: string, patch: AssessmentPatch): Promise<Assessment> {
  return json(await fetch(`/api/assessments/${id}`, body('PATCH', patch)));
}
export async function deleteAssessment(id: string): Promise<void> {
  const res = await fetch(`/api/assessments/${id}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(await asError(res));
}
export async function addFinding(id: string, input: Partial<PtFinding>): Promise<PtFinding> {
  return json(await fetch(`/api/assessments/${id}/findings`, body('POST', input)));
}
export async function patchFinding(id: string, fid: string, patch: Partial<PtFinding>): Promise<PtFinding> {
  return json(await fetch(`/api/assessments/${id}/findings/${fid}`, body('PATCH', patch)));
}
export async function deleteFinding(id: string, fid: string): Promise<void> {
  const res = await fetch(`/api/assessments/${id}/findings/${fid}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(await asError(res));
}
export async function addEvidence(id: string, input: { findingId: string; note?: string; filename?: string; dataUrl?: string }): Promise<Evidence> {
  return json(await fetch(`/api/assessments/${id}/evidence`, body('POST', input)));
}
export async function deleteEvidence(id: string, eid: string): Promise<void> {
  const res = await fetch(`/api/assessments/${id}/evidence/${eid}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(await asError(res));
}
export async function addRetest(id: string, input: { findingId: string; reviewer: string; date: string; result: RetestResult }): Promise<Retest> {
  return json(await fetch(`/api/assessments/${id}/retests`, body('POST', input)));
}
