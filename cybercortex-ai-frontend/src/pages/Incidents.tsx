import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Siren } from 'lucide-react';
import type { IncidentStatus, Severity } from '@/types';
import { useIncidents } from '@/hooks/useApi';
import { useDebounce } from '@/hooks/useDebounce';
import { Card } from '@/components/ui/Card';
import { DataTable } from '@/components/ui/DataTable';
import { ChipGroup, SearchInput, Select, toggleIn } from '@/components/ui/Form';
import { DemoNotice, PageHeader, RiskMeter } from '@/components/ui/Misc';
import { MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { ErrorState, LoadingBlock } from '@/components/ui/States';
import { Tabs } from '@/components/ui/Tabs';
import { INCIDENT_STATUSES, SEVERITIES } from '@/utils/severity';
import { formatDateTime } from '@/utils/format';

export default function Incidents() {
  const incidents = useIncidents();
  const navigate = useNavigate();
  const [status, setStatus] = useState<IncidentStatus | 'All'>('All');
  const [sev, setSev] = useState<Severity[]>([]);
  const [assignee, setAssignee] = useState('all');
  const [q, setQ] = useState('');
  const query = useDebounce(q);

  const list = incidents.data ?? [];
  const assignees = useMemo(() => [...new Set(list.map((i) => i.assignee))].sort(), [list]);
  const rows = useMemo(() => {
    const s = query.toLowerCase();
    return list.filter(
      (i) =>
        (status === 'All' || i.status === status) &&
        (!sev.length || sev.includes(i.severity)) &&
        (assignee === 'all' || i.assignee === assignee) &&
        (!s || [i.id, i.title, i.category, i.primaryAsset ?? '', ...i.affectedAssets, ...i.mitre].some((f) => f.toLowerCase().includes(s))),
    );
  }, [list, status, sev, assignee, query]);

  return (
    <div>
      <PageHeader icon={Siren} title="Incident Management" description="Triage, investigate and track incidents through their lifecycle. Status changes and notes are kept in local demo state." />
      <DemoNotice />
      <Card bodyClassName="p-2 sm:p-3">
        <Tabs
          className="mb-3"
          value={status}
          onChange={setStatus}
          tabs={[{ id: 'All' as const, label: 'All', count: list.length }, ...INCIDENT_STATUSES.map((s) => ({ id: s, label: s, count: list.filter((i) => i.status === s).length }))]}
        />
        <div className="mb-3 flex flex-wrap items-center gap-3 px-1">
          <SearchInput value={q} onChange={setQ} placeholder="Search ID, title, asset, technique…" className="w-full sm:w-80" />
          <Select label="Assigned analyst" value={assignee} onChange={(e) => setAssignee(e.target.value)} className="w-48">
            <option value="all">All analysts</option>
            {assignees.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </Select>
          <ChipGroup label="Severity" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
        </div>
        {incidents.isLoading ? (
          <LoadingBlock rows={8} />
        ) : incidents.isError ? (
          <ErrorState error={incidents.error} onRetry={() => incidents.refetch()} />
        ) : (
          <DataTable
            rows={rows}
            rowKey={(i) => i.id}
            onRowClick={(i) => navigate(`/incidents/${i.id}`)}
            initialSort={{ key: 'detectedAt', dir: 'desc' }}
            columns={[
              { key: 'id', header: 'Incident', render: (i) => <span className="font-mono text-xs text-accent">{i.id}</span> },
              { key: 'title', header: 'Title', render: (i) => <span className="line-clamp-1 text-fg">{i.title}</span> },
              { key: 'severity', header: 'Severity', render: (i) => <SeverityBadge severity={i.severity} /> },
              { key: 'status', header: 'Status', render: (i) => <StatusBadge status={i.status} /> },
              { key: 'riskScore', header: 'Risk', render: (i) => <RiskMeter score={i.riskScore} />, hideBelow: 'sm' },
              { key: 'primaryAsset', header: 'Asset', hideBelow: 'lg', render: (i) => <span className="font-mono text-xs">{i.primaryAsset}</span> },
              { key: 'mitre', header: 'ATT&CK', sortable: false, hideBelow: 'xl', render: (i) => <span className="flex gap-1">{i.mitre.slice(0, 2).map((m) => <MitreTag key={m} id={m} />)}{i.mitre.length > 2 && <span className="text-xs text-subtle">+{i.mitre.length - 2}</span>}</span> },
              { key: 'assignee', header: 'Analyst', hideBelow: 'md' },
              { key: 'detectedAt', header: 'Detected', hideBelow: 'lg', render: (i) => <span className="whitespace-nowrap font-mono text-xs">{formatDateTime(i.detectedAt)}</span> },
            ]}
          />
        )}
      </Card>
    </div>
  );
}
