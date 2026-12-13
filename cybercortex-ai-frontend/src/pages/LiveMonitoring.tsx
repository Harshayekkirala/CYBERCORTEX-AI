import { useEffect, useMemo, useRef, useState } from 'react';
import { Eraser, Pause, Play, Radio } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { LogSource, SecurityEvent, Severity } from '@/types';
import { useDebounce } from '@/hooks/useDebounce';
import { useDatasets, useOverview } from '@/hooks/useApi';
import { api } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { DataTable } from '@/components/ui/DataTable';
import { ChipGroup, SearchInput, Select, toggleIn } from '@/components/ui/Form';
import { DemoNotice, LiveIndicator, PageHeader } from '@/components/ui/Misc';
import { Badge } from '@/components/ui/Badge';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { CategoryBarChart, ChartTooltip, SeverityDonut } from '@/components/charts/Charts';
import { liveColumns } from '@/components/events/eventColumns';
import { EventDrawer } from '@/components/events/EventDrawer';
import { CHART_COLORS, SEVERITIES, chartTheme } from '@/utils/severity';
import { severityCounts } from '@/utils/analytics';
import { formatDateTime } from '@/utils/format';
import { useAppStore } from '@/store/useAppStore';

const SOURCES: LogSource[] = ['Authentication', 'Network', 'Endpoint', 'Application', 'Database'];
const WINDOWS = [
  { id: '15', label: 'Last 15 min of replay time' },
  { id: '60', label: 'Last 60 min of replay time' },
  { id: '360', label: 'Last 6 h of replay time' },
  { id: 'all', label: 'Everything replayed' },
];
const RATES = [1, 5, 20, 60];

/**
 * Chronological replay of the active dataset's stored events (GET /api/events?sort=asc&start=…).
 * Events are fetched in pages from the backend and released in timestamp order; nothing is generated in the browser.
 */
export default function LiveMonitoring() {
  const overview = useOverview();
  const datasets = useDatasets();
  const speed = useAppStore((s) => s.settings.simulationSpeed);
  const autostart = useAppStore((s) => s.settings.liveStreamAutostart);
  const [running, setRunning] = useState(autostart);
  const [perTick, setPerTick] = useState(5);
  const [startAt, setStartAt] = useState('');
  const [stream, setStream] = useState<SecurityEvent[]>([]);
  const [error, setError] = useState<Error | null>(null);
  const buffer = useRef<SecurityEvent[]>([]);
  const page = useRef(1);
  const exhausted = useRef(false);
  const [q, setQ] = useState('');
  const query = useDebounce(q);
  const [sev, setSev] = useState<Severity[]>([]);
  const [src, setSrc] = useState<LogSource[]>([]);
  const [win, setWin] = useState('360');
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [noData, setNoData] = useState(false);

  // The replay start picker is limited to the active dataset's time range (input values are browser-local time).
  const active = datasets.data?.items.find((d) => d.id === datasets.data?.active);
  const [first, last] = active?.timeRange ?? [null, null];
  const toLocalInput = (iso: string | null) => {
    if (!iso) return undefined;
    const d = new Date(iso);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
  };

  const reset = () => {
    setRunning(false);
    setStream([]);
    buffer.current = [];
    page.current = 1;
    exhausted.current = false;
    setNoData(false);
  };
  const mounted = useRef(false);
  useEffect(() => {
    if (!mounted.current) {
      mounted.current = true; // keep the autostart state on first render
      return;
    }
    reset();
    if (startAt) setRunning(true);
  }, [startAt]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!running) return;
    const t = setInterval(async () => {
      try {
        if (buffer.current.length < perTick && !exhausted.current) {
          const r = await api.events({ sort: 'asc', page: page.current, page_size: 500, start: startAt ? new Date(startAt).toISOString() : undefined });
          page.current += 1;
          buffer.current.push(...r.items);
          if (r.items.length < 500) exhausted.current = true;
        }
        // The first tick releases a larger batch so the charts are not blank while the replay builds up.
        const next = buffer.current.splice(0, page.current === 2 && !stream.length ? Math.max(perTick, 150) : perTick);
        if (!next.length && exhausted.current) {
          setRunning(false);
          if (page.current === 2) setNoData(true);
        }
        if (next.length) setStream((prev) => [...next.reverse(), ...prev].slice(0, 2000));
      } catch (e) {
        setError(e as Error);
        setRunning(false);
      }
    }, Math.max(150, 1000 / speed));
    return () => clearInterval(t);
  }, [running, perTick, speed, startAt, stream.length]);

  const now = stream[0] ? new Date(stream[0].timestamp).getTime() : 0;
  const filtered = useMemo(() => {
    const s = query.trim().toLowerCase();
    return stream.filter(
      (e) =>
        (!sev.length || sev.includes(e.severity)) &&
        (!src.length || src.includes(e.source)) &&
        (win === 'all' || now - new Date(e.timestamp).getTime() <= Number(win) * 60_000) &&
        (!s || [e.id, e.eventType, e.username, e.sourceIp, e.destinationIp, e.device].some((f) => (f ?? '').toLowerCase().includes(s))),
    );
  }, [stream, sev, src, win, query, now]);

  // Event rate in 18 bins across the selected replay window.
  const rate = useMemo(() => {
    const bins = 18;
    const span = (win === 'all' ? 24 * 60 : Number(win)) * 60_000;
    const size = span / bins;
    const start = now - span;
    const rows = Array.from({ length: bins }, (_, i) => ({ t: `-${Math.round(((bins - i) * size) / 60_000)}m`, Events: 0, 'High + Critical': 0 }));
    filtered.forEach((e) => {
      const ts = new Date(e.timestamp).getTime();
      if (ts < start) return;
      const i = Math.min(bins - 1, Math.floor((ts - start) / size));
      rows[i].Events++;
      if (e.severity === 'High' || e.severity === 'Critical') rows[i]['High + Critical']++;
    });
    return rows;
  }, [filtered, now, win]);

  const bySource = useMemo(() => SOURCES.map((s) => ({ name: s, value: filtered.filter((e) => e.source === s).length })), [filtered]);

  return (
    <div>
      <PageHeader
        icon={Radio}
        title="Live Security Monitoring"
        description="Chronological replay of the active dataset's stored events across all log sources."
        actions={
          <>
            <LiveIndicator label={`Replaying · ${perTick} events/tick`} paused={!running} />
            <Select label="Replay rate" value={String(perTick)} onChange={(e) => setPerTick(Number(e.target.value))} className="w-36">
              {RATES.map((r) => <option key={r} value={r}>{r} events / tick</option>)}
            </Select>
            <input type="datetime-local" className="input h-9 w-48" aria-label="Replay start time" value={startAt} min={toLocalInput(first)} max={toLocalInput(last)} onChange={(e) => setStartAt(e.target.value)} title="Start replay at (blank = first event of the dataset)" />
            <Button variant={running ? 'secondary' : 'primary'} icon={running ? <Pause size={15} /> : <Play size={15} />} onClick={() => (setError(null), setRunning((r) => !r))}>
              {running ? 'Pause' : stream.length ? 'Resume' : 'Start replay'}
            </Button>
            <Button variant="ghost" icon={<Eraser size={15} />} onClick={reset}>
              Reset
            </Button>
          </>
        }
      />
      <DemoNotice>
        Replay of stored events from {overview.data?.datasetName ?? 'the active dataset'} in timestamp order (GET /api/events?sort=asc). No events are generated in the browser.
        {first && last && <> Dataset covers <span className="font-mono">{formatDateTime(first)}</span> → <span className="font-mono">{formatDateTime(last)}</span>.</>}
        {stream[0] && <> Replay clock: <span className="font-mono">{formatDateTime(stream[0].timestamp)}</span>.</>}
      </DemoNotice>
      {noData && (
        <div role="status" className="mb-4 rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-sm text-fg">
          No events at or after the chosen start time{last && <> — the dataset ends at <span className="font-mono">{formatDateTime(last)}</span></>}.{' '}
          <button className="text-accent hover:underline" onClick={() => setStartAt('')}>Replay from the first event</button>
        </div>
      )}
      {error && <ErrorState error={error} onRetry={() => (setError(null), setRunning(true))} />}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2" title="Event rate" subtitle="Events per bin across the selected replay window (respects filters)">
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={rate} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
              <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="t" stroke={chartTheme.axis} tick={{ fill: chartTheme.axis, fontSize: 11 }} tickLine={false} interval={2} />
              <YAxis stroke={chartTheme.axis} tick={{ fill: chartTheme.axis, fontSize: 11 }} tickLine={false} allowDecimals={false} />
              <Tooltip content={<ChartTooltip />} />
              <Area type="monotone" dataKey="Events" stroke={CHART_COLORS[0]} fill={CHART_COLORS[0]} fillOpacity={0.15} strokeWidth={2} isAnimationActive={false} />
              <Area type="monotone" dataKey="High + Critical" stroke="#EF4444" fill="#EF4444" fillOpacity={0.12} strokeWidth={2} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </Card>
        <Card title="Severity in view">
          <SeverityDonut data={severityCounts(filtered)} height={160} />
        </Card>
      </div>

      <Card className="mt-4" title="Events by log source" subtitle="Current filtered view">
        <CategoryBarChart data={bySource} height={180} />
      </Card>

      <Card
        className="mt-4"
        title={
          <span className="flex items-center gap-2">
            Event stream <Badge tone="neutral">{filtered.length} shown</Badge>
          </span>
        }
        bodyClassName="p-2 sm:p-3"
      >
        <div className="mb-3 grid gap-3 px-1 lg:grid-cols-[1fr_auto]">
          <SearchInput value={q} onChange={setQ} placeholder="Search event ID, user, IP, device…" />
          <Select label="Time range" value={win} onChange={(e) => setWin(e.target.value)} className="lg:w-48">
            {WINDOWS.map((w) => (
              <option key={w.id} value={w.id}>
                {w.label}
              </option>
            ))}
          </Select>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 lg:col-span-2">
            <ChipGroup label="Severity filter" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
            <ChipGroup label="Event source filter" options={SOURCES} selected={src} onToggle={(v) => setSrc((s) => toggleIn(s, v))} />
          </div>
        </div>
        <DataTable
          rows={filtered}
          columns={liveColumns}
          rowKey={(e) => e.id}
          onRowClick={setSelected}
          empty={<EmptyState title={running ? 'Waiting for matching events…' : stream.length ? 'Replay paused' : 'Replay not started'} hint="Press Start replay, or adjust the filters." />}
        />
      </Card>
      <EventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
