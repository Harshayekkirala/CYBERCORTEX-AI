import type { ReactNode } from 'react';
import { AlertTriangle, SearchX } from 'lucide-react';
import { cn } from '@/utils/cn';
import { Button } from './Button';

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('skeleton', className)} aria-hidden />;
}

export function LoadingBlock({ rows = 5, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn('space-y-2.5', className)} role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-9 w-full" />
      ))}
    </div>
  );
}

export function EmptyState({ title = 'No matching records', hint, icon, action }: { title?: string; hint?: string; icon?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      <div className="grid h-11 w-11 place-items-center rounded-full border border-line bg-card-2 text-subtle">{icon ?? <SearchX size={20} />}</div>
      <p className="text-sm font-medium text-fg">{title}</p>
      {hint && <p className="max-w-sm text-xs text-subtle">{hint}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : 'Something went wrong while loading this data.';
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center" role="alert">
      <div className="grid h-11 w-11 place-items-center rounded-full border border-crit/40 bg-crit/10 text-red-300">
        <AlertTriangle size={20} />
      </div>
      <p className="text-sm font-medium text-fg">Unable to load data</p>
      <p className="max-w-md text-xs text-subtle">{message}</p>
      {onRetry && (
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}
