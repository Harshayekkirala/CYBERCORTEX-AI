import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Eye, GitBranch, HelpCircle, Sparkles } from 'lucide-react';
import { useAttackPath, useIncidents, useTechnique } from '@/hooks/useApi';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Select } from '@/components/ui/Form';
import { DemoNotice, KeyValue, PageHeader } from '@/components/ui/Misc';
import { Badge, MitreTag, SeverityBadge } from '@/components/ui/Badge';
import { ErrorState, Skeleton } from '@/components/ui/States';
import { AttackPathFlow, type AttackPathSelection } from '@/components/graphs/AttackPathFlow';
import { EventDrawer } from '@/components/events/EventDrawer';
import { formatDateTime } from '@/utils/format';

export default function AttackPaths() {
  const [params] = useSearchParams();
  const incidents = useIncidents();
  const [incidentId, setIncidentId] = useState(params.get('incident') ?? '');
  const getTechnique = useTechnique();
  useEffect(() => {
    const first = incidents.data?.find((i) => !i.suppressed) ?? incidents.data?.[0];
    if (!incidentId && first) setIncidentId(first.id);
  }, [incidents.data, incidentId]);
  const path = useAttackPath(incidentId);
  const [predict, setPredict] = useState(false);
  const [selected, setSelected] = useState<AttackPathSelection | null>(null);
  const [eventId, setEventId] = useState<string | null>(null);

  useEffect(() => {
    setPredict(false);
    setSelected(null);
  }, [incidentId]);
  useEffect(() => {
    if (path.data && !selected) setSelected({ type: 'stage', id: path.data.stages[0]?.id });
  }, [path.data, selected]);

  const p = path.data;
  const stage = selected?.type === 'stage' ? p?.stages.find((s) => s.id === selected.id) : undefined;
  const prediction = selected?.type === 'prediction' ? p?.predictions[Number(selected.id.replace('pred-', ''))] : undefined;
  const transitions = p?.transitions ?? [];
  const inferred = transitions.filter((t) => t.basis === 'inferred').length;

  return (
    <div>
      <PageHeader
        icon={GitBranch}
        title="Attack Path Analysis"
        description="Time-ordered stages reconstructed from evidence. Transitions are observed (shared entity or direct connection) or inferred (correlation rule only); temporal order alone does not prove causality."
        actions={
          <>
            <Select label="Incident" value={incidentId} onChange={(e) => setIncidentId(e.target.value)} className="w-64">
              {(incidents.data ?? []).map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} · {i.category}{i.suppressed ? ' (suppressed)' : ''}
                </option>
              ))}
            </Select>
            <Button variant={predict ? 'secondary' : 'primary'} icon={<Sparkles size={15} />} onClick={() => setPredict((v) => !v)} disabled={!p?.predictions.length} title={p && !p.predictions.length ? 'No hypothesis is supported by the asset topology for this incident' : undefined}>
              {predict ? 'Hide hypotheses' : `Topology-based next steps (${p?.predictions.length ?? 0})`}
            </Button>
          </>
        }
      />
      <DemoNotice />

      <Card
        title={p ? p.title : 'Attack path'}
        subtitle={p && `${p.stages.length} observed stage(s) · ${transitions.length - inferred} observed and ${inferred} inferred transition(s)`}
        action={
          <div className="flex flex-wrap gap-3 text-xs text-muted">
            <span className="flex items-center gap-1"><Eye size={12} className="text-orange-300" /> Observed transition (solid)</span>
            <span className="flex items-center gap-1"><HelpCircle size={12} /> Inferred transition (dashed)</span>
            <span className="flex items-center gap-1"><Sparkles size={12} className="text-violet-300" /> Hypothetical next step</span>
          </div>
        }
      >
        {!incidentId || path.isLoading ? <Skeleton className="h-[380px]" /> : path.isError ? <ErrorState error={path.error} onRetry={() => path.refetch()} /> : p && p.stages.length === 0 ? <p className="p-6 text-sm text-subtle">No ATT&CK-mapped stages for this incident.</p> : p && <AttackPathFlow path={p} showPredictions={predict} selected={selected} onSelect={setSelected} height={440} />}
        {p?.limitations && p.limitations.length > 0 && <p className="mt-3 text-xs text-subtle">Limitations: {p.limitations.join(' ')}</p>}
        {predict && (
          <p className="mt-3 rounded-lg border border-accent-2/40 bg-accent-2/10 px-3 py-2 text-xs text-violet-200">
            Hypothetical next steps come only from the dataset's asset topology and the versioned precondition model (data/reference/hypothesis_model.json). They are not observed evidence and not predictions from a trained model.
          </p>
        )}
      </Card>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title="Stages" bodyClassName="p-2 sm:p-3">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b border-line text-left">
                  {['Tactic', 'Link from previous', 'Techniques', 'First seen', 'Assets', 'Risk'].map((h) => (
                    <th key={h} className="label px-3 py-2">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {p?.stages.map((s) => (
                  <tr key={s.id} tabIndex={0} onClick={() => setSelected({ type: 'stage', id: s.id })} onKeyDown={(e) => e.key === 'Enter' && setSelected({ type: 'stage', id: s.id })} className={`cursor-pointer border-b border-line/60 hover:bg-card-2 ${stage?.id === s.id ? 'bg-accent/5' : ''}`}>
                    <td className="px-3 py-2.5 text-fg">{s.tactic}</td>
                    <td className="px-3 py-2.5">{(() => { const t = transitions.find((x) => x.to === s.id); return t ? <Badge tone={t.basis === 'observed' ? 'high' : 'neutral'}>{t.basis} link</Badge> : <Badge tone="high">First stage</Badge>; })()}</td>
                    <td className="px-3 py-2.5">
                      <span className="flex flex-wrap gap-1">{s.mitre.length ? s.mitre.map((m) => <MitreTag key={m} id={m} />) : <span className="text-subtle">—</span>}</span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-muted">{s.timestamp ? formatDateTime(s.timestamp) : '—'}</td>
                    <td className="px-3 py-2.5 font-mono text-xs text-muted">{s.assets.join(', ')}</td>
                    <td className="px-3 py-2.5">{s.observed ? <SeverityBadge severity={s.risk} /> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title={prediction ? 'Hypothetical next stage' : 'Stage details'}>
          {prediction ? (
            <div className="space-y-3">
              <Badge tone="violet">Topology-based hypothesis · {prediction.likelihood}</Badge>
              {prediction.ruleId && <p className="font-mono text-[11px] text-subtle">rule {prediction.ruleId}</p>}
              <p className="text-lg font-semibold">{prediction.tactic}</p>
              <p className="flex items-center gap-2 text-sm">
                <MitreTag id={prediction.technique} /> {getTechnique(prediction.technique).name}
              </p>
              <p className="text-sm text-muted">{prediction.rationale}</p>
              {prediction.targets && <p className="text-xs text-subtle">Targets: {prediction.targets.join(', ')}</p>}
              <div>
                <p className="label mb-1.5">Watch for</p>
                <ul className="list-inside list-disc space-y-1 text-sm text-muted">
                  {prediction.watchFor.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </div>
            </div>
          ) : stage ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-2">
                {stage.observed ? <Badge tone="high">Observed</Badge> : <Badge tone="neutral">Hypothesised</Badge>}
                {stage.observed && <SeverityBadge severity={stage.risk} />}
              </div>
              <p className="text-lg font-semibold">{stage.tactic}</p>
              <p className="text-sm text-muted">{stage.description}</p>
              <KeyValue
                items={[
                  ['First seen', stage.timestamp ? formatDateTime(stage.timestamp) : 'No telemetry'],
                  ['Affected assets', stage.assets.join(', ') || '—'],
                  ['Accounts', stage.entities?.users.join(', ') || '—'],
                  ['Evidence events', String(stage.evidenceCount ?? stage.evidence.length)],
                ]}
              />
              {stage.confidenceBasis && <p className="text-xs text-subtle">Confidence basis: {stage.confidenceBasis}</p>}
              {(() => {
                const t = transitions.find((x) => x.to === stage.id);
                return t ? <p className="rounded-lg border border-line p-2 text-xs text-muted"><span className="text-fg">Reasoning ({t.basis}):</span> {t.reasoning}</p> : null;
              })()}
              {stage.missingEvidence && stage.missingEvidence.length > 0 && (
                <ul className="list-inside list-disc text-xs text-amber-200/80">
                  {stage.missingEvidence.map((m) => <li key={m}>{m}</li>)}
                </ul>
              )}
              {stage.mitre.map((m) => (
                <div key={m} className="rounded-lg border border-line p-2.5 text-xs">
                  <span className="flex items-center gap-2">
                    <MitreTag id={m} /> <span className="text-fg">{getTechnique(m).name}</span>
                  </span>
                </div>
              ))}
              <div>
                <p className="label mb-1.5">Evidence references</p>
                {stage.evidence.length === 0 ? (
                  <p className="text-xs text-subtle">None.</p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {stage.evidence.map((id) => (
                      <button key={id} onClick={() => setEventId(id)} className="rounded border border-line px-1.5 py-0.5 font-mono text-[11px] text-accent hover:border-accent/50">
                        {id}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <Link to={`/incidents/${incidentId}`} className="inline-block text-xs text-accent hover:underline">
                Open {incidentId} →
              </Link>
            </div>
          ) : (
            <p className="text-sm text-subtle">Select a stage.</p>
          )}
        </Card>
      </div>
      <EventDrawer eventId={eventId} onClose={() => setEventId(null)} />
    </div>
  );
}
