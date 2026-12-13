import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Database, Download, FilterX, Loader2, Workflow } from 'lucide-react';
import type { CorrelationStatus, LogSource, SecurityEvent, Severity, TimeRange } from '@/types';
import { useEvents, useImports } from '@/hooks/useApi';
import { useDebounce } from '@/hooks/useDebounce';
import { api, type EventQuery } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { DataTable } from '@/components/ui/DataTable';
import { ChipGroup, SearchInput, Select, toggleIn } from '@/components/ui/Form';
import { DemoNotice, PageHeader } from '@/components/ui/Misc';
import { ErrorState, LoadingBlock } from '@/components/ui/States';
import { Badge } from '@/components/ui/Badge';
import { logColumns } from '@/components/events/eventColumns';
import { EventDrawer } from '@/components/events/EventDrawer';
import { SEVERITIES } from '@/utils/severity';
import { downloadCsv } from '@/utils/download';
import { useAppStore } from '@/store/useAppStore';

const SOURCES: LogSource[] = ['Authentication', 'Network', 'Endpoint', 'Application', 'Database'];
const CORR: CorrelationStatus[] = ['Correlated', 'Uncorrelated'];
const EXPORT_LIMIT = 5000;

export default function SecurityEvents() {
  const [params] = useSearchParams();
  const pageSize = useAppStore((s) => s.settings.rowsPerPage);
  const [q, setQ] = useState(params.get('q') ?? '');
  const query = useDebounce(q);
  const [sev, setSev] = useState<Severity[]>([]);
  const [src, setSrc] = useState<LogSource[]>([]);
  const [corr, setCorr] = useState<CorrelationStatus[]>([]);
  const [range, setRange] = useState<TimeRange | 'all'>('all');
  const [sort, setSort] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [exporting, setExporting] = useState(false);

  const filter: EventQuery = useMemo(
    () => ({ q: query || undefined, severity: sev, source: src, correlation: corr, range: range === 'all' ? undefined : range, sort }),
    [query, sev, src, corr, range, sort],
  );
  useEffect(() => setPage(1), [filter]);
  const events = useEvents({ ...filter, page, page_size: pageSize });
  const correlated = useEvents({ ...filter, correlation: ['Correlated'], page_size: 1 });
  const imports = useImports();

  const pipeline = useMemo(() => {
    const jobs = imports.data ?? [];
    const sum = (k: 'totalRows' | 'accepted' | 'rejected' | 'duplicates') => jobs.reduce((s, j) => s + j[k], 0);
    return [
      { stage: 'Collection', n: sum('totalRows'), hint: 'rows read from source files' },
      { stage: 'Parsing', n: sum('totalRows') - jobs.reduce((s, j) => s + (j.summary.rejection_reasons?.parse_error ?? 0), 0), hint: 'parsed (excl. malformed lines)' },
      { stage: 'Normalization', n: sum('accepted') + sum('duplicates'), hint: 'mapped to canonical schema' },
      { stage: 'Validation', n: sum('accepted'), hint: `${sum('rejected')} rejected · ${sum('duplicates')} duplicates dropped` },
      { stage: 'Enrichment', n: sum('accepted'), hint: 'inventory lookups where available' },
      { stage: 'Correlation', n: correlated.data?.total ?? 0, hint: 'in incidents (current filter)' },
    ];
  }, [imports.data, correlated.data]);

  const filtersActive = !!(q || sev.length || src.length || corr.length || range !== 'all');

  const exportCsv = async () => {
    setExporting(true);
    try {
      const rows: SecurityEvent[] = [];
      for (let p = 1; rows.length < EXPORT_LIMIT; p++) {
        const r = await api.events({ ...filter, page: p, page_size: 500 });
        rows.push(...r.items);
        if (r.items.length < 500) break;
      }
      downloadCsv(
        rows.slice(0, EXPORT_LIMIT),
        [
          { key: 'id', label: 'event_id' },
          { key: 'timestamp', label: 'timestamp' },
          { key: 'source', label: 'source' },
          { key: 'rawEventType', label: 'event_type' },
          { key: 'username', label: 'user_id' },
          { key: 'sourceIp', label: 'source_ip' },
          { key: 'destinationIp', label: 'destination_ip' },
          { key: 'device', label: 'device' },
          { key: 'description', label: 'description' },
          { key: 'severity', label: 'severity' },
          { key: 'correlation', label: 'correlation' },
          { key: 'incidentId', label: 'incident_id' },
          { key: 'datasetId', label: 'dataset_id' },
        ],
        `cybercortex-events-${new Date().toISOString().slice(0, 10)}.csv`,
      );
    } finally {
      setExporting(false);
    }
  };

  const total = events.data?.total ?? 0;
  return (
    <div>
      <PageHeader
        icon={Database}
        title="Security Events & Log Management"
        description="Search, filter and inspect normalised events from all log sources (server-side search and pagination)."
        actions={
          <Button variant="primary" icon={exporting ? <Loader2 size={15} className="animate-spin" /> : <Download size={15} />} onClick={exportCsv} disabled={!total || exporting}>
            Export CSV ({Math.min(total, EXPORT_LIMIT).toLocaleString()}{total > EXPORT_LIMIT ? ' max' : ''})
          </Button>
        }
      />
      <DemoNotice />

      <Card title="Event processing pipeline" subtitle="Import totals for the active dataset (from import jobs) and correlated events for the current filter" action={<Workflow size={15} className="text-accent" />}>
        <ol className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
          {pipeline.map((p, i) => (
            <li key={p.stage} className="relative rounded-xl border border-line bg-base p-3">
              <p className="label">
                {i + 1}. {p.stage}
              </p>
              <p className="mt-1 font-mono text-lg font-semibold">{p.n.toLocaleString()}</p>
              <p className="text-[11px] text-subtle">{p.hint}</p>
            </li>
          ))}
        </ol>
      </Card>

      <Card className="mt-4" bodyClassName="p-2 sm:p-3">
        <div className="mb-3 space-y-3 px-1">
          <div className="grid gap-3 md:grid-cols-[1fr_180px_150px_auto]">
            <SearchInput value={q} onChange={setQ} placeholder="Search… supports user:  ip:  src:  dst:  device:  incident:  mitre:  type:" label="Advanced event search" />
            <Select label="Time range" value={range} onChange={(e) => setRange(e.target.value as TimeRange | 'all')}>
              <option value="all">All time</option>
              <option value="24h">Last 24 hours of data</option>
              <option value="7d">Last 7 days of data</option>
              <option value="30d">Last 30 days of data</option>
            </Select>
            <Select label="Sort order" value={sort} onChange={(e) => setSort(e.target.value as 'asc' | 'desc')}>
              <option value="desc">Newest first</option>
              <option value="asc">Oldest first</option>
            </Select>
            <Button
              variant="ghost"
              icon={<FilterX size={15} />}
              disabled={!filtersActive}
              onClick={() => {
                setQ('');
                setSev([]);
                setSrc([]);
                setCorr([]);
                setRange('all');
              }}
            >
              Reset
            </Button>
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            <ChipGroup label="Severity" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
            <ChipGroup label="Source" options={SOURCES} selected={src} onToggle={(v) => setSrc((s) => toggleIn(s, v))} />
            <ChipGroup label="Correlation" options={CORR} selected={corr} onToggle={(v) => setCorr((s) => toggleIn(s, v))} />
          </div>
          <p className="text-xs text-subtle">
            <Badge tone="neutral">{total.toLocaleString()}</Badge> events match · severity reflects the highest rule alert on the event (Low = no rule fired)
          </p>
        </div>
        {events.isLoading ? (
          <LoadingBlock rows={10} />
        ) : events.isError ? (
          <ErrorState error={events.error} onRetry={() => events.refetch()} />
        ) : (
          <DataTable
            rows={events.data?.items ?? []}
            columns={logColumns}
            rowKey={(e) => e.id}
            onRowClick={setSelected}
            server={{ page, pageSize, total, onPage: setPage, loading: events.isFetching }}
          />
        )}
      </Card>
      <EventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
