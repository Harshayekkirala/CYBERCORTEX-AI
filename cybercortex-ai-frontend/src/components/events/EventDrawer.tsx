import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Circle } from 'lucide-react';
import type { SecurityEvent } from '@/types';
import { Drawer } from '@/components/ui/Drawer';
import { Badge, MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { JsonViewer, KeyValue } from '@/components/ui/Misc';
import { ErrorState, LoadingBlock } from '@/components/ui/States';
import { Tabs } from '@/components/ui/Tabs';
import { useEvent, useTechnique } from '@/hooks/useApi';
import { formatDateTime } from '@/utils/format';
import { cn } from '@/utils/cn';

export const PIPELINE = ['Collection', 'Parsing', 'Normalization', 'Validation', 'Enrichment', 'Correlation'] as const;

/** Stages an event has completed. Every stored event passed collection → validation; enrichment and correlation depend on the event. */
export function pipelineProgress(e: SecurityEvent) {
  if (e.correlation === 'Correlated') return 6;
  return e.deviceFromInventory ? 5 : 4;
}

export function PipelineStages({ event }: { event?: SecurityEvent }) {
  const done = event ? pipelineProgress(event) : 6;
  return (
    <ol className="flex flex-wrap items-center gap-1.5 text-xs" aria-label="Event processing pipeline">
      {PIPELINE.map((stage, i) => {
        const complete = i < done || (stage === 'Correlation' && done === 6);
        const skipped = stage === 'Enrichment' && done < 5;
        return (
          <li key={stage} className="flex items-center gap-1.5">
            <span className={cn('inline-flex items-center gap-1 rounded-md border px-2 py-1', complete && !skipped ? 'border-accent/40 bg-accent/10 text-fg' : 'border-line text-subtle')} title={skipped ? 'No inventory enrichment applied to this event' : undefined}>
              {complete && !skipped ? <CheckCircle2 size={12} className="text-accent" /> : <Circle size={12} />}
              {stage}
            </span>
            {i < PIPELINE.length - 1 && <ArrowRight size={12} className="text-subtle" aria-hidden />}
          </li>
        );
      })}
    </ol>
  );
}

type Tab = 'details' | 'normalized' | 'raw' | 'related';
const dash = (v: string | null | undefined) => (v ? <span className="font-mono">{v}</span> : <span className="text-subtle">— (not in source)</span>);

/** Pass either a listed event (shown immediately) or just its ID; full detail is always fetched from the API. */
export function EventDrawer({ event, eventId, onClose }: { event?: SecurityEvent | null; eventId?: string | null; onClose: () => void }) {
  const [tab, setTab] = useState<Tab>('details');
  const id = event?.id ?? eventId ?? null;
  const detail = useEvent(id);
  const technique = useTechnique();
  const e = detail.data ?? event ?? null;
  const d = detail.data;
  return (
    <Drawer
      open={!!id}
      onClose={() => {
        setTab('details');
        onClose();
      }}
      title={e ? `${e.id} · ${e.eventType}` : id ?? ''}
      subtitle={
        e && (
          <span className="flex flex-wrap items-center gap-2">
            {formatDateTime(e.timestamp)} <SeverityBadge severity={e.severity} /> <Badge tone="neutral">{e.datasetId}</Badge>
          </span>
        )
      }
    >
      {!e && detail.isLoading && <LoadingBlock rows={6} />}
      {detail.isError && <ErrorState error={detail.error} onRetry={() => detail.refetch()} />}
      {e && (
        <div className="space-y-5">
          <Tabs
            value={tab}
            onChange={setTab}
            tabs={[
              { id: 'details', label: 'Details' },
              { id: 'normalized', label: 'Normalized' },
              { id: 'raw', label: 'Raw record' },
              { id: 'related', label: 'Related incidents', count: d?.incidents.length ?? (e.incidentId ? 1 : 0) },
            ]}
          />
          {tab === 'details' && (
            <>
              <p className="text-sm text-muted">{e.description}</p>
              <KeyValue
                items={[
                  ['Event source', e.source],
                  ['Username', dash(e.username)],
                  ['Source IP', dash(e.sourceIp)],
                  ['Destination IP', dash(e.destinationIp)],
                  ['Device', e.device ? <span className="font-mono">{e.device}{e.deviceFromInventory && <span className="ml-1 text-[11px] text-subtle">(resolved from inventory)</span>}</span> : dash(null)],
                  ['Status', <StatusBadge status={e.status} />],
                  ['Correlation', <StatusBadge status={e.correlation} />],
                  ['MITRE ATT&CK', e.mitre ? <span className="flex items-center gap-2"><MitreTag id={e.mitre} /> <span className="text-xs text-subtle">{technique(e.mitre).name}</span></span> : '—'],
                ]}
              />
              {d && d.alerts.length > 0 && (
                <div>
                  <p className="label mb-2">Rule alerts on this event</p>
                  <ul className="space-y-1 text-xs">
                    {d.alerts.map((a) => (
                      <li key={a.id} className="flex items-center gap-2">
                        <SeverityBadge severity={a.severity} /> <span className="font-mono text-subtle">{a.rule}</span> <span className="text-fg">{a.name}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              <div>
                <p className="label mb-2">Processing pipeline</p>
                <PipelineStages event={e} />
              </div>
            </>
          )}
          {tab === 'normalized' && (d ? <JsonViewer data={d.normalized} /> : <LoadingBlock rows={6} />)}
          {tab === 'raw' &&
            (d ? (
              <>
                <p className="text-xs text-subtle">{d.rawNote}</p>
                <JsonViewer data={d.raw ?? { note: 'Original record not stored for this event.' }} />
              </>
            ) : (
              <LoadingBlock rows={6} />
            ))}
          {tab === 'related' &&
            (d && d.incidents.length ? (
              <div className="space-y-2">
                {d.incidents.map((incident) => (
                  <Link key={incident.id} to={`/incidents/${incident.id}`} className="block rounded-xl border border-line p-4 hover:border-accent/50">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-sm text-accent">{incident.id}</span>
                      <span className="flex items-center gap-2">
                        {incident.suppressed && <Badge tone="neutral">Suppressed</Badge>}
                        <SeverityBadge severity={incident.severity} />
                      </span>
                    </div>
                    <p className="mt-1 text-sm text-fg">{incident.title}</p>
                    <p className="mt-1 text-xs text-subtle">
                      {incident.eventCount} correlated events · risk {incident.riskScore}
                    </p>
                  </Link>
                ))}
              </div>
            ) : (
              <p className="text-sm text-subtle">{d ? 'This event has not been correlated with an incident.' : 'Loading…'}</p>
            ))}
        </div>
      )}
    </Drawer>
  );
}
