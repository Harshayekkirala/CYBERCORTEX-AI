import type { ReactNode } from 'react';
import { motion } from 'framer-motion';
import type { LucideIcon } from 'lucide-react';
import { ArrowDownRight, ArrowUpRight, FlaskConical } from 'lucide-react';
import { cn } from '@/utils/cn';
import { useOverview } from '@/hooks/useApi';
import { Skeleton } from './States';

export function PageHeader({ title, description, actions, icon: Icon }: { title: string; description?: ReactNode; actions?: ReactNode; icon?: LucideIcon }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="flex min-w-0 items-start gap-3">
        {Icon && (
          <div className="hidden h-10 w-10 shrink-0 place-items-center rounded-xl border border-accent/30 bg-accent/10 text-accent sm:grid">
            <Icon size={20} />
          </div>
        )}
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight sm:text-2xl">{title}</h1>
          {description && <p className="mt-1 max-w-3xl text-sm text-subtle">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const DATA_NOTICE: Record<string, string> = {
  synthetic: 'Synthetic data: fictional Northwind Health Services, reserved IP ranges and .example domains. Attack activity is inert generated telemetry.',
  public: 'Public dataset (network flows only): no user, endpoint, application or database telemetry. Evaluated separately from the synthetic scenarios.',
  upload: 'Uploaded records: fields missing from the source stay empty; nothing is inferred into them.',
};

/** States where the records on a page come from, so synthetic or partial data is never mistaken for real telemetry. */
export function DemoNotice({ children }: { children?: ReactNode }) {
  const o = useOverview();
  const text = children ?? (o.data ? DATA_NOTICE[o.data.datasetKind] : null);
  if (!text) return null;
  return (
    <div className="mb-4 flex items-start gap-2 rounded-lg border border-warn/30 bg-warn/5 px-3 py-2 text-xs text-amber-200">
      <FlaskConical size={14} className="mt-0.5 shrink-0" />
      <span>{text}</span>
    </div>
  );
}

export function StatCard({
  label,
  value,
  icon: Icon,
  tone = 'accent',
  trend,
  status,
  loading,
}: {
  label: string;
  value: ReactNode;
  icon: LucideIcon;
  tone?: 'accent' | 'violet' | 'crit' | 'ok' | 'warn';
  trend?: { value: string; up: boolean; good: boolean };
  status?: ReactNode;
  loading?: boolean;
}) {
  const toneCls = {
    accent: 'text-accent bg-accent/10 border-accent/30',
    violet: 'text-violet-300 bg-accent-2/15 border-accent-2/30',
    crit: 'text-red-300 bg-crit/10 border-crit/30',
    ok: 'text-emerald-300 bg-ok/10 border-ok/30',
    warn: 'text-amber-300 bg-warn/10 border-warn/30',
  }[tone];
  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.25 }} className="card relative overflow-hidden p-4">
      <div className="flex items-start justify-between gap-2">
        <p className="text-xs font-medium text-subtle">{label}</p>
        <div className={cn('grid h-8 w-8 place-items-center rounded-lg border', toneCls)}>
          <Icon size={16} />
        </div>
      </div>
      {loading ? <Skeleton className="mt-2 h-8 w-20" /> : <p className="mt-1 font-mono text-2xl font-semibold tracking-tight text-fg">{value}</p>}
      <div className="mt-2 flex min-h-5 flex-wrap items-center gap-2 text-xs">
        {trend && (
          <span className={cn('inline-flex items-center gap-0.5', trend.good ? 'text-emerald-300' : 'text-red-300')}>
            {trend.up ? <ArrowUpRight size={13} /> : <ArrowDownRight size={13} />}
            {trend.value}
          </span>
        )}
        {status}
      </div>
    </motion.div>
  );
}

export function LiveIndicator({ label = 'Live', paused }: { label?: string; paused?: boolean }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-xs font-medium', paused ? 'text-subtle' : 'text-emerald-300')}>
      {paused ? <span className="inline-block h-2 w-2 rounded-full bg-current" /> : <span className="live-dot" />}
      {paused ? 'Paused' : label}
    </span>
  );
}

export function ProgressBar({ value, max = 100, color, label }: { value: number; max?: number; color?: string; label?: string }) {
  const pct = Math.max(0, Math.min(100, (value / max) * 100));
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-card-2" role="progressbar" aria-valuenow={value} aria-valuemin={0} aria-valuemax={max} aria-label={label}>
      <div className="h-full rounded-full transition-all duration-500" style={{ width: `${pct}%`, background: color ?? 'var(--cc-accent)' }} />
    </div>
  );
}

export function RiskMeter({ score }: { score: number }) {
  const color = score >= 85 ? '#EF4444' : score >= 65 ? '#F97316' : score >= 40 ? '#EAB308' : '#38BDF8';
  return (
    <div className="flex items-center gap-2">
      <div className="w-16">
        <ProgressBar value={score} color={color} label="Risk score" />
      </div>
      <span className="font-mono text-xs text-fg">{score}</span>
    </div>
  );
}

export function KeyValue({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2.5 text-sm sm:grid-cols-2">
      {items.map(([k, v]) => (
        <div key={k} className="min-w-0">
          <dt className="label">{k}</dt>
          <dd className="mt-0.5 break-words text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function JsonViewer({ data }: { data: unknown }) {
  const json = JSON.stringify(data, null, 2);
  const html = json
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?/g, (m, str, colon, lit) => {
      if (str) return colon ? `<span style="color:#7dd3fc">${str}</span>${colon}` : `<span style="color:#86efac">${str}</span>`;
      if (lit) return `<span style="color:#c4b5fd">${m}</span>`;
      return `<span style="color:#fcd34d">${m}</span>`;
    });
  return <pre className="overflow-x-auto rounded-lg border border-line bg-base p-3 font-mono text-xs leading-relaxed text-muted" dangerouslySetInnerHTML={{ __html: html }} />;
}
