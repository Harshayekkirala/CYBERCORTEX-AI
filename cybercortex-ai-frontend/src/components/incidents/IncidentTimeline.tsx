import { Bot, Flag, MousePointerClick, ShieldCheck, UserRound } from 'lucide-react';
import type { TimelineEntry } from '@/types';
import { formatDateTime } from '@/utils/format';
import { cn } from '@/utils/cn';

const KIND = {
  event: { icon: MousePointerClick, cls: 'text-accent border-accent/40 bg-accent/10', label: 'Event' },
  evidence: { icon: MousePointerClick, cls: 'text-violet-300 border-accent-2/40 bg-accent-2/10', label: 'Agent evidence' },
  detection: { icon: Flag, cls: 'text-orange-300 border-high/40 bg-high/10', label: 'Detection' },
  agent: { icon: Bot, cls: 'text-violet-300 border-accent-2/40 bg-accent-2/10', label: 'Agent' },
  analyst: { icon: UserRound, cls: 'text-muted border-line-strong bg-card-2', label: 'Analyst' },
  response: { icon: ShieldCheck, cls: 'text-emerald-300 border-ok/40 bg-ok/10', label: 'Response' },
} as const;

export function IncidentTimeline({ entries, onEvent }: { entries: TimelineEntry[]; onEvent?: (eventId: string) => void }) {
  return (
    <ol className="relative space-y-4 border-l border-line pl-6">
      {entries.map((t, i) => {
        const k = KIND[t.kind];
        const Icon = k.icon;
        return (
          <li key={`${t.time}-${i}`} className="relative">
            <span className={cn('absolute -left-[37px] grid h-6 w-6 place-items-center rounded-full border', k.cls)}>
              <Icon size={12} />
            </span>
            <div className="flex flex-wrap items-center gap-2 text-xs text-subtle">
              <span className="font-mono">{formatDateTime(t.time)}</span>
              <span>· {k.label}</span>
              {t.eventId &&
                (onEvent ? (
                  <button onClick={() => onEvent(t.eventId!)} className="font-mono text-accent hover:underline">
                    {t.eventId}
                  </button>
                ) : (
                  <span className="font-mono text-accent">{t.eventId}</span>
                ))}
            </div>
            <p className="mt-0.5 text-sm font-medium text-fg">{t.title}</p>
            <p className="text-xs text-muted">{t.detail}</p>
          </li>
        );
      })}
    </ol>
  );
}
