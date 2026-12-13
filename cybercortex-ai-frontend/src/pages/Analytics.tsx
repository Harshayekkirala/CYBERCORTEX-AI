import { useState } from 'react';
import { BarChart3, Download, EyeOff, Link2, ShieldAlert } from 'lucide-react';
import type { LogSource, Severity, TimeRange } from '@/types';
import { useAgents, useAnalytics, useEvents } from '@/hooks/useApi';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { ChipGroup, toggleIn } from '@/components/ui/Form';
import { DemoNotice, PageHeader, StatCard } from '@/components/ui/Misc';
import { Segmented } from '@/components/ui/Tabs';
import { ErrorState, Skeleton } from '@/components/ui/States';
import { CategoryBarChart, EventTimelineChart, RankedBarChart, SeverityDonut, SeverityStackChart } from '@/components/charts/Charts';
import { CHART_COLORS, SEVERITIES, severityColor } from '@/utils/severity';
import { downloadJson } from '@/utils/download';

const SOURCES: LogSource[] = ['Authentication', 'Network', 'Endpoint', 'Application', 'Database'];
const RANGES: { id: TimeRange; label: string }[] = [
  { id: '24h', label: '24h' },
  { id: '7d', label: '7 days' },
  { id: '30d', label: '30 days' },
];

export default function Analytics() {
  const [range, setRange] = useState<TimeRange>('7d');
  const [src, setSrc] = useState<LogSource[]>([]);
  const [sev, setSev] = useState<Severity[]>([]);
  const summary = useAnalytics(range, src, sev);
  const correlated = useEvents({ range, source: src, severity: sev, correlation: ['Correlated'], page_size: 1 });
  const agents = useAgents();
  const d = summary.data;

  const total = d?.buckets.reduce((s, b) => s + b.total, 0) ?? 0;
  const hc = (d?.severity.find((x) => x.name === 'Critical')?.value ?? 0) + (d?.severity.find((x) => x.name === 'High')?.value ?? 0);
  const corr = correlated.data?.total ?? 0;
  const agentMetrics = (agents.data ?? []).map((a) => ({ name: a.name.replace(' Agent', ''), value: a.executions.length }));

  return (
    <div>
      <PageHeader
        icon={BarChart3}
        title="Security Analytics"
        description="Aggregates computed by the backend (GET /api/analytics/summary) over the active dataset; ranges are anchored at its latest event."
        actions={
          <Button icon={<Download size={15} />} disabled={!d} onClick={() => d && downloadJson({ filters: { range, sources: src, severities: sev }, summary: d }, `cybercortex-analytics-${range}.json`)}>
            Export data
          </Button>
        }
      />
      <DemoNotice />

      <div className="card mb-4 flex flex-wrap items-center gap-x-6 gap-y-3 p-3">
        <Segmented label="Time range" options={RANGES} value={range} onChange={setRange} />
        <ChipGroup label="Log source" options={SOURCES} selected={src} onToggle={(v) => setSrc((s) => toggleIn(s, v))} />
        <ChipGroup label="Severity" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard loading={!d} label="Events in view" value={total.toLocaleString()} icon={BarChart3} />
        <StatCard loading={!d} label="High + Critical share" value={`${total ? ((hc / total) * 100).toFixed(1) : 0}%`} icon={ShieldAlert} tone="crit" />
        <StatCard loading={!d || correlated.isLoading} label="Correlated to incidents" value={`${corr.toLocaleString()} (${total ? ((corr / total) * 100).toFixed(1) : 0}%)`} icon={Link2} tone="violet" />
        <StatCard loading={!d} label="Suppressed incidents" value={d?.suppressedIncidents ?? 0} icon={EyeOff} tone="ok" status={<span className="text-subtle">explained by benign context</span>} />
      </div>

      {summary.isError ? (
        <Card className="mt-4"><ErrorState error={summary.error} onRetry={() => summary.refetch()} /></Card>
      ) : !d ? (
        <div className="mt-4 grid gap-4 xl:grid-cols-2">
          {Array.from({ length: 4 }, (_, i) => (
            <Skeleton key={i} className="h-72" />
          ))}
        </div>
      ) : (
        <>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="Security events over time" subtitle={`${d.bucketHours}-hour buckets`}><EventTimelineChart data={d.buckets} /></Card>
            <Card title="Events by severity over time" subtitle="Severity = highest rule alert on the event; Low = no rule fired"><SeverityStackChart data={d.buckets} /></Card>
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card title="Event severity distribution"><SeverityDonut data={d.severity} /></Card>
            <Card title="Log source distribution"><CategoryBarChart data={d.bySource} height={220} /></Card>
            <Card title="Incident status breakdown" subtitle="Non-suppressed incidents"><CategoryBarChart data={d.incidentStatus} height={220} /></Card>
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="Incidents by severity" subtitle="Non-suppressed incidents in the active dataset">
              <RankedBarChart data={d.incidentsBySeverity} colorBy={(name) => severityColor[name as Severity]} valueLabel="Incidents" />
            </Card>
            <Card title="Attack technique frequency" subtitle="Events mapped to ATT&CK in open incidents (selected range)">
              {d.techniques.length ? <RankedBarChart data={d.techniques.map((t) => ({ name: `${t.id} ${t.name.split(':')[0]}`.slice(0, 28), value: t.value }))} color={CHART_COLORS[2]} valueLabel="Events" /> : <p className="py-16 text-center text-sm text-subtle">No ATT&CK-mapped events in this range.</p>}
            </Card>
          </div>
          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card title="Alerts by detection rule" subtitle="All rule alerts (including those later suppressed)">
              <RankedBarChart data={d.alertsByRule.slice(0, 12)} color={CHART_COLORS[0]} valueLabel="Alerts" />
            </Card>
            <Card title="Hosts in escalated incidents" subtitle="Events per host in non-suppressed incidents (selected range)">
              {d.topHosts.length ? <RankedBarChart data={d.topHosts} color={CHART_COLORS[1]} valueLabel="Events" /> : <p className="py-16 text-center text-sm text-subtle">None in this range.</p>}
            </Card>
            <Card title="Agent activity" subtitle="Recorded agent runs per agent">
              <RankedBarChart data={agentMetrics} color={CHART_COLORS[3] ?? CHART_COLORS[0]} valueLabel="Runs" />
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
