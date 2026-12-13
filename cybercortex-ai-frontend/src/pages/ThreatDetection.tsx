import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Clock, Crosshair, ExternalLink, Server, ShieldAlert } from 'lucide-react';
import type { Severity, Threat } from '@/types';
import { useTechnique, useThreats } from '@/hooks/useApi';
import { useDebounce } from '@/hooks/useDebounce';
import { Card } from '@/components/ui/Card';
import { Drawer } from '@/components/ui/Drawer';
import { ChipGroup, SearchInput, Select, toggleIn } from '@/components/ui/Form';
import { DemoNotice, KeyValue, PageHeader, ProgressBar, StatCard } from '@/components/ui/Misc';
import { MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States';
import { EventDrawer } from '@/components/events/EventDrawer';
import { SEVERITIES, severityColor, severityRank } from '@/utils/severity';
import { formatDateTime } from '@/utils/format';
import { cn } from '@/utils/cn';

const STATUSES: Threat['status'][] = ['Escalated', 'Suppressed', 'Mitigated', 'Active'];
const THREAT_CATEGORIES = [
  'Suspicious authentication',
  'Brute-force login attempts',
  'Credential compromise',
  'Privilege escalation',
  'Lateral movement',
  'Unusual network connections',
  'Suspicious endpoint activity',
  'Potential data exfiltration',
  'Ransomware-related behavior',
];

function ThreatCard({ t, onOpen }: { t: Threat; onOpen: () => void }) {
  return (
    <motion.button
      layout
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      onClick={onOpen}
      className="card group flex flex-col gap-3 p-4 text-left transition hover:border-line-strong"
      style={{ borderLeft: `3px solid ${severityColor[t.severity]}` }}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="font-mono text-[11px] text-subtle">
            {t.id} · {t.detector}
          </p>
          <p className="mt-0.5 font-medium text-fg group-hover:text-accent">{t.title}</p>
        </div>
        <SeverityBadge severity={t.severity} />
      </div>
      <p className="line-clamp-2 text-xs text-muted">{t.description}</p>
      <div className="grid grid-cols-2 gap-3 text-xs">
        <div>
          <div className="mb-1 flex justify-between text-subtle">
            <span>Confidence</span>
            <span className="font-mono text-fg">{t.confidence}%</span>
          </div>
          <ProgressBar value={t.confidence} label="Detection confidence" />
        </div>
        <div>
          <div className="mb-1 flex justify-between text-subtle">
            <span>Risk score</span>
            <span className="font-mono text-fg">{t.riskScore ?? '—'}</span>
          </div>
          <ProgressBar value={t.riskScore ?? 0} color={severityColor[t.severity]} label="Incident risk score" />
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5">
        {t.mitre.map((m) => (
          <MitreTag key={m} id={m} />
        ))}
      </div>
      <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3 text-xs text-subtle">
        <span className="flex items-center gap-1">
          <Server size={12} /> {t.affectedSystems.join(', ')}
        </span>
        <span className="flex items-center gap-2">
          <Clock size={12} /> {formatDateTime(t.detectedAt)} <StatusBadge status={t.status} />
        </span>
      </div>
    </motion.button>
  );
}

export default function ThreatDetection() {
  const threats = useThreats();
  const [params] = useSearchParams();
  const [q, setQ] = useState('');
  const query = useDebounce(q);
  const [cat, setCat] = useState('all');
  const [sev, setSev] = useState<Severity[]>([]);
  const [status, setStatus] = useState<Threat['status'][]>([]);
  const [sort, setSort] = useState<'risk' | 'time' | 'confidence'>('risk');
  const [open, setOpen] = useState<Threat | null>(null);
  const [event, setEvent] = useState<string | null>(null);
  const technique = useTechnique();

  const list = threats.data ?? [];
  useEffect(() => {
    const focus = params.get('focus');
    if (focus && list.length) setOpen(list.find((t) => t.id === focus) ?? null);
  }, [params, list]);

  const filtered = useMemo(() => {
    const s = query.toLowerCase();
    const out = list.filter(
      (t) =>
        (cat === 'all' || t.category === cat) &&
        (!sev.length || sev.includes(t.severity)) &&
        (!status.length || status.includes(t.status)) &&
        (!s || [t.id, t.title, t.description, ...t.affectedSystems, ...t.mitre].some((f) => f.toLowerCase().includes(s))),
    );
    return out.sort((a, b) =>
      sort === 'risk' ? (b.riskScore ?? 0) - (a.riskScore ?? 0) : sort === 'confidence' ? b.confidence - a.confidence : b.detectedAt.localeCompare(a.detectedAt),
    );
  }, [list, cat, sev, status, query, sort]);

  const catCounts = useMemo(() => THREAT_CATEGORIES.map((c) => ({ c, n: list.filter((t) => t.category === c).length, max: list.filter((t) => t.category === c).reduce<Severity>((m, t) => (severityRank[t.severity] > severityRank[m] ? t.severity : m), 'Low') })), [list]);
  const avgConf = list.length ? Math.round(list.reduce((s, t) => s + t.confidence, 0) / list.length) : 0;

  return (
    <div>
      <PageHeader icon={ShieldAlert} title="Threat Detection" description="Detections produced by correlation rules across identity, network, endpoint, application and database telemetry." />
      <DemoNotice>Each card is one rule alert. Confidence is the rule's documented heuristic; risk is the score of the incident the alert belongs to. "Suppressed" alerts belong to incidents the Triage Agent explained with benign context (kept visible for audit).</DemoNotice>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard loading={threats.isLoading} label="Total detections" value={list.length} icon={Crosshair} />
        <StatCard loading={threats.isLoading} label="Suppressed (benign context)" value={list.filter((t) => t.status === 'Suppressed').length} icon={ShieldAlert} tone="warn" />
        <StatCard loading={threats.isLoading} label="Escalated to incidents" value={list.filter((t) => t.status === 'Escalated').length} icon={ExternalLink} tone="crit" />
        <StatCard loading={threats.isLoading} label="Average rule confidence" value={`${avgConf}%`} icon={Crosshair} tone="violet" />
      </div>

      <Card className="mt-4" title="Threat categories" subtitle="Select a category to filter detections">
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
          <button onClick={() => setCat('all')} className={cn('rounded-xl border px-3 py-2.5 text-left text-sm transition', cat === 'all' ? 'border-accent/60 bg-accent/10' : 'border-line hover:border-line-strong')}>
            <span className="font-medium">All categories</span>
            <span className="float-right font-mono text-subtle">{list.length}</span>
          </button>
          {catCounts.map(({ c, n, max }) => (
            <button key={c} onClick={() => setCat(c)} className={cn('flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-left text-sm transition', cat === c ? 'border-accent/60 bg-accent/10' : 'border-line hover:border-line-strong')}>
              <span className="flex min-w-0 items-center gap-2">
                <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: n ? severityColor[max] : '#2B4066' }} />
                <span className="truncate">{c}</span>
              </span>
              <span className="font-mono text-subtle">{n}</span>
            </button>
          ))}
        </div>
      </Card>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search detections, systems, techniques…" className="w-full sm:w-80" />
        <Select label="Sort detections" value={sort} onChange={(e) => setSort(e.target.value as typeof sort)} className="w-44">
          <option value="risk">Sort: risk score</option>
          <option value="confidence">Sort: confidence</option>
          <option value="time">Sort: newest</option>
        </Select>
        <ChipGroup label="Severity" options={SEVERITIES} selected={sev} onToggle={(v) => setSev((s) => toggleIn(s, v))} />
        <ChipGroup label="Status" options={STATUSES} selected={status} onToggle={(v) => setStatus((s) => toggleIn(s, v))} />
      </div>

      <div className="mt-4">
        {threats.isLoading ? (
          <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-56" />
            ))}
          </div>
        ) : threats.isError ? (
          <Card><ErrorState error={threats.error} onRetry={() => threats.refetch()} /></Card>
        ) : filtered.length === 0 ? (
          <Card><EmptyState hint="No detections match the selected filters." /></Card>
        ) : (
          <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
            {filtered.map((t) => (
              <ThreatCard key={t.id} t={t} onOpen={() => setOpen(t)} />
            ))}
          </div>
        )}
      </div>

      <Drawer open={!!open} onClose={() => setOpen(null)} title={open ? `${open.id} · ${open.title}` : ''} subtitle={open && <span className="flex items-center gap-2"><SeverityBadge severity={open.severity} /> <StatusBadge status={open.status} /> {open.category}</span>}>
        {open && (
          <div className="space-y-6">
            <p className="text-sm text-muted">{open.description}</p>
            <KeyValue
              items={[
                ['Detected', formatDateTime(open.detectedAt)],
                ['Detector rule', <span className="font-mono">{open.detector}</span>],
                ['Confidence', `${open.confidence}%`],
                ['Incident risk score', open.riskScore !== null ? `${open.riskScore} / 100` : '—'],
                ['Affected systems', open.affectedSystems.join(', ')],
                ['Linked incident', open.incidentId ? <Link className="font-mono text-accent hover:underline" to={`/incidents/${open.incidentId}`}>{open.incidentId}</Link> : 'Not escalated'],
              ]}
            />
            <section>
              <p className="label mb-2">Detection evidence</p>
              {open.evidence.length === 0 && <p className="text-sm text-subtle">No supporting events in the current dataset window.</p>}
              <ul className="space-y-2">
                {open.evidence.map((ev) => {
                  return (
                    <li key={ev.eventId}>
                      <button onClick={() => setEvent(ev.eventId)} className="w-full rounded-lg border border-line bg-base p-3 text-left hover:border-accent/50">
                        <span className="font-mono text-xs text-accent">{ev.eventId}</span>
                        <p className="text-xs text-subtle">{ev.summary}</p>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </section>
            <section>
              <p className="label mb-2">MITRE ATT&CK mapping</p>
              <ul className="space-y-2">
                {open.mitre.map((m) => {
                  const t = technique(m);
                  return (
                    <li key={m} className="rounded-lg border border-line p-3">
                      <div className="flex items-center gap-2">
                        <MitreTag id={m} /> <span className="text-sm font-medium">{t.name}</span>
                      </div>
                      <p className="mt-1 text-xs text-subtle">
                        <span className="text-muted">{t.tactic}</span> — {t.description}
                      </p>
                    </li>
                  );
                })}
              </ul>
            </section>
          </div>
        )}
      </Drawer>
      <EventDrawer eventId={event} onClose={() => setEvent(null)} />
    </div>
  );
}
