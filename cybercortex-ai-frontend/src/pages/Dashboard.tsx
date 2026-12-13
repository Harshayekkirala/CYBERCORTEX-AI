import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Activity, BrainCircuit, CheckCircle2, LayoutDashboard, Server, ShieldAlert, Siren, Zap } from 'lucide-react';
import type { SecurityEvent, TimeRange } from '@/types';
import { useAgents, useAnalytics, useAnchor, useEvents, useIncidents, useOverview } from '@/hooks/useApi';
import { Card } from '@/components/ui/Card';
import { DataTable } from '@/components/ui/DataTable';
import { DemoNotice, LiveIndicator, PageHeader, RiskMeter, StatCard } from '@/components/ui/Misc';
import { Segmented } from '@/components/ui/Tabs';
import { MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { ErrorState, LoadingBlock, Skeleton } from '@/components/ui/States';
import { EventTimelineChart, RankedBarChart, SeverityDonut } from '@/components/charts/Charts';
import { liveColumns } from '@/components/events/eventColumns';
import { EventDrawer } from '@/components/events/EventDrawer';
import { AGENT_ICON } from '@/components/agents/agentMeta';
import { formatNumber, timeAgo } from '@/utils/format';

const RANGES: { id: TimeRange; label: string }[] = [
  { id: '24h', label: '24 hours' },
  { id: '7d', label: '7 days' },
  { id: '30d', label: '30 days' },
];

export default function Dashboard() {
  const overview = useOverview();
  const [range, setRange] = useState<TimeRange>('24h');
  const analytics = useAnalytics(range);
  const day = useAnalytics('24h');
  const recent = useEvents({ page_size: 40, sort: 'desc' });
  const incidents = useIncidents();
  const agents = useAgents();
  const anchor = useAnchor();
  const navigate = useNavigate();
  const [selected, setSelected] = useState<SecurityEvent | null>(null);

  const trend = useMemo(() => {
    const b = day.data?.buckets ?? [];
    const cur = b.slice(-12).reduce((s, x) => s + x.total, 0);
    const prev = b.slice(-24, -12).reduce((s, x) => s + x.total, 0);
    return { pct: prev ? ((cur - prev) / prev) * 100 : 0 };
  }, [day.data]);
  const techniques = analytics.data?.techniques.slice(0, 8) ?? [];
  const openIncidents = useMemo(() => (incidents.data ?? []).filter((i) => !i.suppressed), [incidents.data]);

  const o = overview.data;
  return (
    <div>
      <PageHeader
        icon={LayoutDashboard}
        title="Security Command Center"
        description={o ? `Consolidated view of ${o.datasetName}. Relative ranges are anchored at the dataset's latest event (${new Date(anchor).toUTCString().replace('GMT', 'UTC')}).` : 'Consolidated view of events, detections, incidents and agent activity.'}
        actions={<LiveIndicator label="Backend connected" paused={overview.isError} />}
      />
      <DemoNotice />

      {overview.isError ? (
        <Card><ErrorState error={overview.error} onRetry={() => overview.refetch()} /></Card>
      ) : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <StatCard loading={!o} label="Total Security Events" value={o && formatNumber(o.totalEvents)} icon={Activity} trend={{ value: `${Math.abs(trend.pct).toFixed(1)}% last 12h vs prior 12h`, up: trend.pct >= 0, good: trend.pct < 0 }} />
          <StatCard loading={!o} label="Active Threats" value={o?.activeThreats} icon={ShieldAlert} tone="warn" status={<span className="text-subtle">alerts in open incidents · {o?.totalAlerts ?? 0} total</span>} />
          <StatCard loading={!o} label="Critical Incidents" value={o?.criticalIncidents} icon={Siren} tone="crit" status={<span className="inline-flex items-center gap-1 text-red-300">{o?.openIncidents ?? 0} open · {o?.suppressedIncidents ?? 0} suppressed</span>} />
          <StatCard loading={!o} label="Resolved Incidents" value={o?.resolvedIncidents} icon={CheckCircle2} tone="ok" status={<span className="text-subtle">resolved or closed</span>} />
          <StatCard loading={!o} label="Monitored Assets" value={o?.monitoredAssets} icon={Server} tone="violet" status={<span className="text-subtle">from the dataset inventory</span>} />
          <StatCard loading={!o} label="AI Agents Online" value={o && `${o.agentsOnline}/${o.agentsTotal}`} icon={BrainCircuit} status={<span className={o && o.agentsOnline < o.agentsTotal ? 'text-red-300' : 'text-emerald-300'}>{o?.agentRuns ?? 0} recorded runs</span>} />
        </div>
      )}

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card
          className="xl:col-span-2"
          title="Threat Activity Timeline"
          subtitle="Security events over time · all log sources"
          action={<Segmented label="Time range" options={RANGES} value={range} onChange={setRange} />}
        >
          {analytics.isLoading ? <Skeleton className="h-[260px] w-full" /> : analytics.isError ? <ErrorState error={analytics.error} onRetry={() => analytics.refetch()} /> : <EventTimelineChart data={analytics.data!.buckets} />}
        </Card>
        <Card title="Threat Severity Distribution" subtitle={`Events in the last ${RANGES.find((r) => r.id === range)!.label}`}>
          {analytics.isLoading ? <Skeleton className="h-[200px] w-full" /> : <SeverityDonut data={analytics.data?.severity ?? []} />}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card
          className="xl:col-span-2"
          title="Latest Security Events"
          subtitle="Newest events in the active dataset · open the replay view for chronological playback"
          action={<Link to="/monitoring" className="text-xs text-accent hover:underline">Open event replay →</Link>}
          bodyClassName="p-2 sm:p-3"
        >
          {recent.isLoading ? <LoadingBlock rows={6} /> : recent.isError ? <ErrorState error={recent.error} onRetry={() => recent.refetch()} /> : <DataTable rows={recent.data?.items ?? []} columns={liveColumns} rowKey={(e) => e.id} onRowClick={setSelected} pageSize={8} />}
        </Card>
        <Card title="AI Agent Activity" subtitle="Status of the six specialised agents" action={<Link to="/agents" className="text-xs text-accent hover:underline">Agent center →</Link>}>
          {agents.isLoading ? (
            <LoadingBlock rows={6} />
          ) : (
            <ul className="space-y-3">
              {agents.data?.map((a) => {
                const Icon = AGENT_ICON[a.id];
                return (
                  <li key={a.id} className="flex items-start gap-3">
                    <div className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-line bg-card-2 text-accent">
                      <Icon size={15} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <p className="truncate text-sm font-medium">{a.name}</p>
                        <StatusBadge status={a.status} />
                      </div>
                      <p className="truncate text-xs text-subtle">{a.currentTask}</p>
                      <p className="text-[11px] text-subtle">{a.lastExecution ? `Last run ${timeAgo(a.lastExecution)}` : 'No runs yet'}</p>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title="Recent Incidents" action={<Link to="/incidents" className="text-xs text-accent hover:underline">All incidents →</Link>} bodyClassName="p-2 sm:p-3">
          {incidents.isLoading ? (
            <LoadingBlock rows={5} />
          ) : (
            <DataTable
              rows={openIncidents}
              rowKey={(i) => i.id}
              onRowClick={(i) => navigate(`/incidents/${i.id}`)}
              pageSize={6}
              columns={[
                { key: 'id', header: 'Incident', render: (i) => <span className="font-mono text-xs text-accent">{i.id}</span> },
                { key: 'category', header: 'Threat category', render: (i) => <span className="text-fg">{i.category}</span> },
                { key: 'primaryAsset', header: 'Affected asset', hideBelow: 'md', render: (i) => <span className="font-mono text-xs">{i.primaryAsset ?? '—'}</span> },
                { key: 'severity', header: 'Severity', render: (i) => <SeverityBadge severity={i.severity} />, hideBelow: 'sm' },
                { key: 'riskScore', header: 'Risk', render: (i) => <RiskMeter score={i.riskScore} /> },
                { key: 'status', header: 'Status', render: (i) => <StatusBadge status={i.status} /> },
              ]}
            />
          )}
        </Card>
        <Card title="Attack Technique Overview" subtitle="Events mapped to each ATT&CK technique in open (non-suppressed) incidents" action={<Zap size={15} className="text-violet-300" />}>
          {analytics.isLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : (
            <>
              <RankedBarChart data={techniques.map((t) => ({ name: `${t.id} ${t.name.split(':')[0]}`.slice(0, 26), value: t.value }))} valueLabel="Events" />
              <div className="mt-3 flex flex-wrap gap-1.5">
                {techniques.slice(0, 6).map(({ id }) => (
                  <MitreTag key={id} id={id} />
                ))}
              </div>
            </>
          )}
        </Card>
      </div>

      <EventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
