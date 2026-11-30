import type { Finding, Severity } from './types';

export const severities: Severity[] = ['Critical', 'High', 'Medium', 'Low'];

export const severityColors: Record<Severity, string> = {
  Critical: '#ff677a', High: '#fb9d66', Medium: '#2187c0', Low: '#35d3aa',
};

export const severityPill = (s: Severity) =>
  s === 'Critical' ? 'red' : s === 'High' ? 'orange' : s === 'Medium' ? 'purple' : 'green';

/** Count findings per severity (used by dashboard + findings page). */
export function countBySeverity(findings: Finding[]) {
  return severities.map((severity) => ({
    severity,
    count: findings.filter((x) => x.severity === severity).length,
  }));
}

// Live findings come from the backend store (empty until scans populate them).
