import { useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Braces, FileText, GitBranch, Loader2, MessageSquarePlus, Printer, Sparkles } from 'lucide-react';
import type { IncidentStatus } from '@/types';
import { useAddNote, useAttackPath, useGenerateReport, useIncident, usePatchIncident, useTechnique } from '@/hooks/useApi';
import { API_BASE_URL } from '@/services';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Form';
import { DemoNotice, KeyValue, ProgressBar, RiskMeter } from '@/components/ui/Misc';
import { Badge, MitreTag, SeverityBadge, StatusBadge } from '@/components/ui/Badge';
import { EmptyState, ErrorState, LoadingBlock, Skeleton } from '@/components/ui/States';
import { Tabs } from '@/components/ui/Tabs';
import { IncidentTimeline } from '@/components/incidents/IncidentTimeline';
import { EventDrawer } from '@/components/events/EventDrawer';
import { AttackPathFlow } from '@/components/graphs/AttackPathFlow';
import { AGENT_ICON } from '@/components/agents/agentMeta';
import { INCIDENT_STATUSES } from '@/utils/severity';
import { formatDateTime, timeAgo } from '@/utils/format';

type Tab = 'overview' | 'timeline' | 'evidence' | 'entities' | 'agents' | 'path' | 'recs';
const ANALYSTS = ['Unassigned', 'A. Rivera', 'S. Chen', 'J. Okafor', 'M. Haddad'];

export default function IncidentDetail() {
  const { id } = useParams();
  const incident = useIncident(id);
  const path = useAttackPath(id ?? '');
  const patch = usePatchIncident();
  const addNote = useAddNote();
  const report = useGenerateReport();
  const getTechnique = useTechnique();
  const [tab, setTab] = useState<Tab>('overview');
  const [draft, setDraft] = useState('');
  const [eventId, setEventId] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState('');
  const [reportId, setReportId] = useState<string | null>(null);

  const myNotes = incident.data?.notes ?? [];
  const openEvent = (eid: string) => setEventId(eid);
  const findingsByKind = useMemo(() => {
    const f = incident.data?.agentFindings ?? [];
    return { suspicious: f.filter((x) => x.kind === 'suspicious'), context: f.filter((x) => x.kind !== 'suspicious') };
  }, [incident.data]);

  if (incident.isLoading)
    return (
      <div className="space-y-4">
        <Skeleton className="h-24" />
        <LoadingBlock rows={8} />
      </div>
    );
  if (incident.isError || !incident.data)
    return (
      <Card>
        <ErrorState error={incident.error ?? new Error('Incident not found')} onRetry={() => incident.refetch()} />
        <div className="text-center">
          <Link to="/incidents" className="text-sm text-accent hover:underline">
            ← Back to incidents
          </Link>
        </div>
      </Card>
    );

  const inc = incident.data;
  const update = (p: { status?: IncidentStatus; assignee?: string }) =>
    patch.mutate(
      { id: inc.id, patch: p },
      {
        onSuccess: () => {
          setSavedMsg('Saved (recorded in incident history)');
          setTimeout(() => setSavedMsg(''), 2500);
        },
      },
    );

  return (
    <div>
      <Link to="/incidents" className="mb-3 inline-flex items-center gap-1 text-xs text-subtle hover:text-fg">
        <ArrowLeft size={14} /> Incidents
      </Link>
      <div className="card mb-4 p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-sm text-accent">{inc.id}</span>
              <SeverityBadge severity={inc.severity} />
              <StatusBadge status={inc.status} />
              <Badge tone="neutral">{inc.category}</Badge>
            </div>
            <h1 className="mt-2 text-xl font-semibold tracking-tight">{inc.title}</h1>
            <p className="mt-1 text-xs text-subtle">
              Detected {formatDateTime(inc.detectedAt)} · Updated {formatDateTime(inc.updatedAt)}
            </p>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="block">
              <span className="label mb-1 block">Status</span>
              <Select label="Incident status" value={inc.status} onChange={(e) => update({ status: e.target.value as IncidentStatus })} className="w-40">
                {INCIDENT_STATUSES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </Select>
            </label>
            <label className="block">
              <span className="label mb-1 block">Assigned analyst</span>
              <Select label="Assigned analyst" value={inc.assignee} onChange={(e) => update({ assignee: e.target.value })} className="w-40">
                {ANALYSTS.map((a) => (
                  <option key={a}>{a}</option>
                ))}
              </Select>
            </label>
            <Button
              icon={report.isPending ? <Loader2 size={15} className="animate-spin" /> : <FileText size={15} />}
              disabled={report.isPending}
              onClick={() => report.mutate(inc.id, { onSuccess: (r) => setReportId(r.id) })}
            >
              Generate report
            </Button>
            <Link to={`/explainable-ai?incident=${inc.id}`}>
              <Button icon={<Sparkles size={15} />}>Explain</Button>
            </Link>
          </div>
        </div>
        {(savedMsg || patch.isPending) && <p className="mt-2 text-xs text-emerald-300" role="status">{patch.isPending ? 'Saving…' : savedMsg}</p>}
        {patch.isError && <p className="mt-2 text-xs text-red-300" role="alert">{(patch.error as Error).message}</p>}
        {reportId && (
          <div className="mt-3 flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent/5 px-3 py-2 text-xs" role="status">
            Report <span className="font-mono text-accent">{reportId}</span> generated.
            <a href={`${API_BASE_URL}/api/reports/${reportId}/export.html`} target="_blank" rel="noreferrer"><Button size="sm" icon={<Printer size={13} />}>Printable HTML</Button></a>
            <a href={`${API_BASE_URL}/api/reports/${reportId}/export.json`}><Button size="sm" icon={<Braces size={13} />}>JSON</Button></a>
            <Link to={`/reports?report=${reportId}`} className="text-accent hover:underline">Open in Reports →</Link>
          </div>
        )}
        {report.isError && <p className="mt-2 text-xs text-red-300" role="alert">{(report.error as Error).message}</p>}
        {inc.suppressed && (
          <p className="mt-3 rounded-lg border border-line bg-card-2 px-3 py-2 text-xs text-muted">
            <strong className="text-fg">Suppressed by the Triage Agent.</strong> {inc.suppressionReason} The alerts stay visible for audit; changing the status re-opens analyst handling.
          </p>
        )}
      </div>
      <DemoNotice />

      <Tabs
        className="mb-4"
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'overview', label: 'Overview' },
          { id: 'timeline', label: 'Timeline', count: inc.timeline.length },
          { id: 'evidence', label: 'Evidence', count: inc.evidence.length },
          { id: 'entities', label: 'Related Entities', count: inc.entities.length },
          { id: 'agents', label: 'AI Agent Findings', count: inc.agentFindings.length },
          { id: 'path', label: 'Attack Path' },
          { id: 'recs', label: 'Recommendations', count: inc.recommendations.length },
        ]}
      />

      {tab === 'overview' && (
        <div className="grid gap-4 xl:grid-cols-3">
          <Card className="xl:col-span-2" title="Summary">
            <p className="text-sm leading-relaxed text-muted">{inc.description}</p>
            <div className="mt-5">
              <KeyValue
                items={[
                  ['Risk score', <RiskMeter score={inc.riskScore} />],
                  ['Detection confidence', `${inc.confidence}%`],
                  ['Primary asset', <span className="font-mono">{inc.primaryAsset ?? '—'}</span>],
                  ['Affected assets', inc.affectedAssets.join(', ') || '—'],
                  ['Correlated events', `${inc.eventIds.length} alerted + ${inc.supportingEventIds.length} added by agents`],
                  ['Priority', inc.priority],
                ]}
              />
            </div>
            <p className="label mb-2 mt-5">MITRE ATT&CK techniques</p>
            <div className="flex flex-wrap gap-1.5">
              {inc.mitre.map((m) => (
                <span key={m} className="flex items-center gap-1.5 rounded-lg border border-line px-2 py-1 text-xs">
                  <MitreTag id={m} /> {getTechnique(m).name}
                </span>
              ))}
            </div>
            <p className="label mb-2 mt-5">Severity scoring (explicit factors · heuristic, not calibrated)</p>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[420px] text-xs">
                <tbody>
                  {inc.riskFactors.map((f) => (
                    <tr key={f.name} className="border-b border-line/60">
                      <td className="py-1.5 pr-3 text-fg">{f.name}</td>
                      <td className="w-28 py-1.5 pr-3"><ProgressBar value={f.score} max={10} label={f.name} /></td>
                      <td className="py-1.5 pr-3 font-mono text-fg">{f.score}/10{f.weight ? ` ×${f.weight}` : ''}</td>
                      <td className="py-1.5 text-muted">{f.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {inc.correlationBasis.length > 0 && (
              <>
                <p className="label mb-2 mt-5">Why these alerts were joined (correlation basis)</p>
                <ul className="space-y-1 text-xs text-muted">
                  {inc.correlationBasis.slice(0, 12).map((b, i) => (
                    <li key={i}>
                      <span className="font-mono text-accent">{b.rule}</span> · {b.key} {b.gap_minutes !== undefined && `· gap ${b.gap_minutes} min`} {b.description && `— ${b.description}`}
                    </li>
                  ))}
                </ul>
              </>
            )}
            {inc.missingEvidence.length > 0 && (
              <>
                <p className="label mb-2 mt-5">Missing evidence &amp; limitations</p>
                <ul className="list-inside list-disc space-y-1 text-xs text-muted">
                  {inc.missingEvidence.map((m) => <li key={m}>{m}</li>)}
                </ul>
              </>
            )}
          </Card>
          <Card title="Investigation notes" subtitle="Stored in the backend and included in reports">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!draft.trim()) return;
                addNote.mutate({ id: inc.id, text: draft.trim() }, { onSuccess: () => setDraft('') });
              }}
            >
              <label className="sr-only" htmlFor="note">
                Add investigation note
              </label>
              <textarea id="note" className="input min-h-24 resize-y" value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="Add an investigation note…" />
              <Button type="submit" variant="primary" size="sm" className="mt-2" icon={<MessageSquarePlus size={14} />} disabled={!draft.trim() || addNote.isPending}>
                Add note
              </Button>
              {addNote.isError && <p className="mt-1 text-xs text-red-300">{(addNote.error as Error).message}</p>}
            </form>
            <ul className="mt-4 space-y-3">
              {myNotes.length === 0 && <li className="text-xs text-subtle">No notes yet.</li>}
              {myNotes.map((n) => (
                <li key={n.id} className="rounded-lg border border-line bg-base p-3">
                  <p className="whitespace-pre-wrap text-sm text-fg">{n.text}</p>
                  <p className="mt-1 text-[11px] text-subtle">
                    {n.author} · {timeAgo(n.createdAt)}
                  </p>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      )}

      {tab === 'timeline' && (
        <Card title="Incident timeline" subtitle="Events, detections, agent runs and analyst actions in chronological order">
          <IncidentTimeline entries={inc.timeline} onEvent={openEvent} />
        </Card>
      )}

      {tab === 'evidence' && (
        <Card title="Evidence" subtitle="One item per suspicious agent finding; weight = share of total finding confidence (heuristic, not a model attribution)">
          <ul className="grid gap-3 md:grid-cols-2">
            {inc.evidence.map((ev) => (
              <li key={ev.id} className="rounded-xl border border-line bg-base p-4">
                <div className="flex items-center justify-between gap-2">
                  <Badge tone="neutral">{ev.type}</Badge>
                  {ev.eventId && (
                    <button onClick={() => openEvent(ev.eventId!)} className="font-mono text-xs text-accent hover:underline">
                      {ev.eventId}
                    </button>
                  )}
                </div>
                <p className="mt-2 text-sm font-medium text-fg">{ev.title}</p>
                <p className="text-xs text-muted">{ev.detail}</p>
                <p className="mt-1 text-[11px] text-subtle">{ev.eventCount ?? 1} supporting event(s) · {ev.agent} agent</p>
                <div className="mt-3 flex items-center gap-2 text-xs text-subtle">
                  <span>Weight</span>
                  <ProgressBar value={ev.weight} max={0.5} label="Evidence weight" />
                  <span className="font-mono text-fg">{Math.round(ev.weight * 100)}%</span>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      )}

      {tab === 'entities' && (
        <Card title="Related entities" action={<Link to={`/knowledge-graph?incident=${inc.id}`} className="text-xs text-accent hover:underline">Open in knowledge graph →</Link>}>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[480px] text-sm">
              <thead>
                <tr className="border-b border-line text-left">
                  <th className="label px-3 py-2">Type</th>
                  <th className="label px-3 py-2">Value</th>
                  <th className="label px-3 py-2">Role in incident</th>
                </tr>
              </thead>
              <tbody>
                {inc.entities.map((e) => (
                  <tr key={`${e.type}-${e.value}`} className="border-b border-line/60">
                    <td className="px-3 py-2.5"><Badge tone="neutral">{e.type}</Badge></td>
                    <td className="px-3 py-2.5 font-mono text-xs text-fg">{e.value}</td>
                    <td className="px-3 py-2.5 text-muted">{e.role}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {tab === 'agents' && (
        <div className="space-y-4">
          {[
            { title: 'Suspicious findings', items: findingsByKind.suspicious },
            { title: 'Context and assessment (benign context, triage, narrative)', items: findingsByKind.context },
          ].map((group) => (
            <div key={group.title}>
              <p className="label mb-2">{group.title} ({group.items.length})</p>
              <div className="grid gap-3 md:grid-cols-2">
                {group.items.map((f) => {
                  const Icon = AGENT_ICON[f.agentId];
                  return (
                    <Card
                      key={f.findingId}
                      title={<span className="flex items-center gap-2"><Icon size={15} className="text-accent" /> {f.agentName}</span>}
                      action={<Badge tone={f.kind === 'suspicious' ? 'high' : f.kind === 'benign_context' ? 'ok' : 'neutral'}>{f.findingType.replace(/_/g, ' ')}</Badge>}
                    >
                      <p className="text-sm text-fg">{f.finding}</p>
                      <div className="mt-3 flex items-center gap-2 text-xs text-subtle">
                        Confidence <ProgressBar value={f.confidence} label="Finding confidence" /> <span className="font-mono text-fg">{f.confidence}%</span>
                      </div>
                      <p className="mt-2 text-[11px] text-subtle"><span className="text-muted">Method:</span> {f.method}</p>
                      <p className="text-[11px] text-subtle"><span className="text-muted">Confidence basis (heuristic):</span> {f.confidenceBasis}</p>
                      {f.attackMappings.length > 0 && (
                        <ul className="mt-2 space-y-1">
                          {f.attackMappings.map((m) => (
                            <li key={m.technique} className="flex items-start gap-2 text-[11px] text-subtle"><MitreTag id={m.technique} /> <span>{m.justification}</span></li>
                          ))}
                        </ul>
                      )}
                      {f.limitations.length > 0 && <p className="mt-2 text-[11px] text-amber-200/80">Limitations: {f.limitations.join(' ')}</p>}
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {f.evidenceRefs.slice(0, 12).map((r) => (
                          <button key={r} onClick={() => openEvent(r)} className="rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-accent hover:border-accent/50">
                            {r}
                          </button>
                        ))}
                        {f.evidenceRefs.length > 12 && <span className="text-[11px] text-subtle">+{f.evidenceRefs.length - 12} more</span>}
                      </div>
                    </Card>
                  );
                })}
              </div>
            </div>
          ))}
          {inc.agentNotes.length > 0 && (
            <Card title="Shared incident context log" subtitle="Messages the agents posted to the shared context during the last run">
              <ol className="space-y-1.5 text-xs">
                {inc.agentNotes.map((n, i) => (
                  <li key={i}><span className="font-mono text-accent">{n.agent}</span> <span className="text-muted">{n.text}</span></li>
                ))}
              </ol>
            </Card>
          )}
        </div>
      )}

      {tab === 'path' && (
        <Card title="Attack path" subtitle="Time-ordered observed stages; dashed transitions rely on correlation rules only" action={<Link to={`/attack-paths?incident=${inc.id}`}><Button size="sm" icon={<GitBranch size={14} />}>Full analysis</Button></Link>}>
          {path.data ? <AttackPathFlow path={path.data} height={320} /> : path.isError ? <ErrorState error={path.error} /> : <Skeleton className="h-80" />}
        </Card>
      )}

      {tab === 'recs' && (
        <Card title="Recommended actions">
          {inc.recommendations.length === 0 ? (
            <EmptyState title="No recommendations" />
          ) : (
            <ol className="space-y-3">
              {inc.recommendations.map((r, i) => (
                <li key={i} className="flex gap-3 rounded-xl border border-line bg-base p-4">
                  <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-card-2 font-mono text-xs">{i + 1}</span>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="text-sm font-medium text-fg">{r.action}</p>
                      <Badge tone={r.priority === 'Immediate' ? 'crit' : r.priority === 'Short-term' ? 'warn' : 'neutral'}>{r.priority}</Badge>
                    </div>
                    <p className="mt-0.5 text-xs text-muted">{r.rationale}</p>
                  </div>
                </li>
              ))}
            </ol>
          )}
          <p className="mt-4 text-xs text-subtle">Recommendations are advisory. The frontend does not execute containment actions.</p>
        </Card>
      )}

      <EventDrawer eventId={eventId} onClose={() => setEventId(null)} />
    </div>
  );
}
