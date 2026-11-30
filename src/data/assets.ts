import type { Environment } from './types';

export const departments = ['Engineering', 'Finance', 'HR', 'Operations', 'Sales', 'Security'];
export const serverTypes = ['Application', 'Database', 'Web', 'File', 'Infrastructure', 'Backup'];
export const environments: Environment[] = ['Production', 'Staging', 'Development'];

export const typeIcons: Record<string, string> = {
  Application: '▣', Database: '◫', Web: '◎', File: '▤', Infrastructure: '⬡', Backup: '↺',
};
export const departmentIcons: Record<string, string> = {
  Engineering: '⌘', Finance: '◈', HR: '♧', Operations: '⚒', Sales: '◉', Security: '✦',
};

/** Categorical palette shared by every chart (order = category order). */
export const palette = ['#09b8a6', '#2187c0', '#31d19f', '#f4b348', '#65a2eb', '#e97586'];

export const riskColor = (risk: number) =>
  risk >= 85 ? 'var(--red)' : risk >= 60 ? 'var(--amber)' : 'var(--green)';

// Live assets come from the backend store (empty until scans populate them).
// See DataContext / GET /api/data.
