import type { ReactNode } from 'react';

interface Props {
  icon?: string;
  title: string;
  hint?: string;
  action?: ReactNode;
  compact?: boolean;
}

/** Consistent "no data yet" placeholder used wherever live data is empty. */
export default function EmptyState({ icon = '◌', title, hint, action, compact }: Props) {
  return (
    <div className={`empty-state${compact ? ' compact' : ''}`}>
      <div className="empty-ico" aria-hidden="true">{icon}</div>
      <div className="empty-title">{title}</div>
      {hint && <div className="empty-hint">{hint}</div>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}
