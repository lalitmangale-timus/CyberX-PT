import type { Agent } from './types';

export const agents: Agent[] = [
  { icon: '✦', name: 'Planning Agent', description: 'Chooses applicable checks and creates a bounded test plan.' },
  { icon: '⌘', name: 'SAST Agent', description: 'Coordinates static code analysis tasks.' },
  { icon: '◎', name: 'DAST Agent', description: 'Coordinates approved runtime security checks.' },
  { icon: '◇', name: 'Validation Agent', description: 'Reviews test evidence and differentiates suspected from verified.' },
  { icon: '⬡', name: 'Correlation Agent', description: 'Links related assets and findings.' },
  { icon: '▤', name: 'Reporting Agent', description: 'Creates remediation summaries and reports.' },
];
