import type { ReactNode } from 'react';
import { AlertOctagon, AlertTriangle, CircleDot, Info } from 'lucide-react';
import type { IncidentStatus, Severity } from '@/types';
import { cn } from '@/utils/cn';

export type Tone = 'neutral' | 'accent' | 'violet' | 'ok' | 'warn' | 'crit' | 'high' | 'med' | 'low';

const toneClass: Record<Tone, string> = {
  neutral: 'bg-card-2 text-muted border-line',
  accent: 'bg-accent/10 text-accent border-accent/30',
  violet: 'bg-accent-2/15 text-violet-300 border-accent-2/35',
  ok: 'bg-ok/10 text-emerald-300 border-ok/30',
  warn: 'bg-warn/10 text-amber-300 border-warn/30',
  crit: 'bg-crit/12 text-red-300 border-crit/35',
  high: 'bg-high/12 text-orange-300 border-high/35',
  med: 'bg-med/10 text-yellow-200 border-med/30',
  low: 'bg-low/10 text-sky-300 border-low/30',
};

export function Badge({ tone = 'neutral', children, className, icon }: { tone?: Tone; children: ReactNode; className?: string; icon?: ReactNode }) {
  return (
    <span className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium', toneClass[tone], className)}>
      {icon}
      {children}
    </span>
  );
}

const sevTone: Record<Severity, Tone> = { Critical: 'crit', High: 'high', Medium: 'med', Low: 'low' };
const sevIcon: Record<Severity, ReactNode> = {
  Critical: <AlertOctagon size={11} aria-hidden />,
  High: <AlertTriangle size={11} aria-hidden />,
  Medium: <CircleDot size={11} aria-hidden />,
  Low: <Info size={11} aria-hidden />,
};

/** Severity always carries an icon + label, never color alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge tone={sevTone[severity]} icon={sevIcon[severity]}>
      {severity}
    </Badge>
  );
}

const statusTone: Record<string, Tone> = {
  Informational: 'neutral',
  Failed: 'crit',
  New: 'accent',
  Investigating: 'violet',
  Contained: 'warn',
  Resolved: 'ok',
  Closed: 'neutral',
  Active: 'crit',
  Escalated: 'high',
  Mitigated: 'ok',
  'False Positive': 'neutral',
  Triaged: 'violet',
  Suppressed: 'neutral',
  Correlated: 'violet',
  Pending: 'warn',
  Uncorrelated: 'neutral',
  Processing: 'accent',
  Idle: 'neutral',
  Offline: 'crit',
  Draft: 'warn',
  Final: 'ok',
  Completed: 'ok',
  'No Findings': 'neutral',
};

export function StatusBadge({ status }: { status: IncidentStatus | string }) {
  return <Badge tone={statusTone[status] ?? 'neutral'}>{status}</Badge>;
}

export function DemoBadge({ label = 'Demo data' }: { label?: string }) {
  return (
    <Badge tone="warn" className="uppercase tracking-wide">
      {label}
    </Badge>
  );
}

export function MitreTag({ id }: { id: string }) {
  return (
    <a
      href={`https://attack.mitre.org/techniques/${id.replace('.', '/')}/`}
      target="_blank"
      rel="noreferrer"
      className="inline-flex rounded-md border border-accent-2/35 bg-accent-2/10 px-1.5 py-0.5 font-mono text-[11px] text-violet-300 hover:bg-accent-2/20"
      title="Open technique on attack.mitre.org"
      onClick={(e) => e.stopPropagation()}
    >
      {id}
    </a>
  );
}
